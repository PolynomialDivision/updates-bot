//! Outbound HTTP, after radar-bot's `fetch.rs`: the live client or recorded answers (tests and
//! `--fixtures` runs), behind the same limits.
//!
//! - At most [`HttpOptions::max_in_flight`] requests at once and
//!   [`HttpOptions::max_per_host`] per host.
//! - Every attempt has a time limit for sending and, separately, for reading the body; a body
//!   over the request's cap is dropped while reading.
//! - No redirect is followed unless the request asks for it (registry blobs live on a CDN);
//!   then the `Authorization` header never goes to another host than the one it was meant
//!   for, and https never goes down to http.
//! - Timeouts, connection failures and 429/5xx are tried again with exponential waits and
//!   jitter, `Retry-After` honoured up to [`HttpOptions::max_wait`]. A host that says its
//!   budget is spent (`x-ratelimit-remaining: 0`, `ratelimit-remaining: 0`) gets no further
//!   GET until its reset: Docker Hub counts manifest GETs, not HEADs, so HEADs go on.
//! - Credentials are a [`Secret`] header: never in a log line, an error or a recording.
//!
//! The module knows nothing of registries or GitHub, so that it can move to mxbot-common.

use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::clock::{Clock, Jitter, Timestamp};
use crate::config::Secret;

/// Limits and timing of the client.
#[derive(Debug, Clone)]
pub struct HttpOptions {
    pub agent: String,
    /// For sending a request and, again, for reading its body.
    pub timeout: Duration,
    pub max_in_flight: usize,
    pub max_per_host: usize,
    /// Attempts of one request in all (1 = no retry).
    pub attempts: u32,
    /// The longest wait between attempts; a `Retry-After` beyond it ends the retries.
    pub max_wait: Duration,
    /// How long a host is left alone after saying its budget is spent without saying when it
    /// resets.
    pub exhausted_pause: Duration,
}

impl Default for HttpOptions {
    fn default() -> Self {
        HttpOptions {
            agent: format!("updates-bot/{}", env!("CARGO_PKG_VERSION")),
            timeout: Duration::from_secs(30),
            max_in_flight: 8,
            max_per_host: 3,
            attempts: 3,
            max_wait: Duration::from_secs(30),
            exhausted_pause: Duration::from_secs(15 * 60),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    Head,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Head => "HEAD",
        }
    }
}

/// One request.
#[derive(Debug, Clone)]
pub struct Request {
    method: Method,
    url: String,
    headers: Vec<(String, String)>,
    authorization: Option<Secret>,
    max_bytes: usize,
    follow_redirects: bool,
    label: &'static str,
}

/// The body cap unless a request sets its own.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

impl Request {
    pub fn get(url: impl Into<String>) -> Self {
        Self::new(Method::Get, url.into())
    }

    pub fn head(url: impl Into<String>) -> Self {
        Self::new(Method::Head, url.into())
    }

    fn new(method: Method, url: String) -> Self {
        Request {
            method,
            url,
            headers: Vec::new(),
            authorization: None,
            max_bytes: MAX_BODY_BYTES,
            follow_redirects: false,
            label: "other",
        }
    }

    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_ascii_lowercase(), value.into()));
        self
    }

    /// The whole `Authorization` value (`Bearer …`, `Basic …`); only ever sent to this
    /// request's own host.
    pub fn authorization(mut self, value: Secret) -> Self {
        self.authorization = Some(value);
        self
    }

    pub fn max_bytes(mut self, max: usize) -> Self {
        self.max_bytes = max;
        self
    }

    pub fn follow_redirects(mut self) -> Self {
        self.follow_redirects = true;
        self
    }

    /// What the request is for, in the request counts (`tags`, `manifest`, `token`, …).
    pub fn label(mut self, label: &'static str) -> Self {
        self.label = label;
        self
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

/// An answer.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    /// Header names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The URL that answered (after redirects).
    pub url: String,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// A request that produced no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    Timeout,
    Connect(String),
    /// The body was longer than the cap (bytes).
    TooLarge(usize),
    /// Not sent: the host said its budget is spent until then.
    Exhausted {
        host: String,
        until: Timestamp,
    },
    /// Not sent: an unusable URL or redirect.
    Refused(String),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::Timeout => write!(f, "timed out"),
            FetchError::Connect(why) => write!(f, "{why}"),
            FetchError::TooLarge(cap) => write!(f, "answer larger than {cap} bytes"),
            FetchError::Exhausted { host, until } => write!(
                f,
                "{host} rate limit spent until {}",
                crate::clock::rfc3339(*until)
            ),
            FetchError::Refused(why) => write!(f, "refused: {why}"),
        }
    }
}

/// Requests sent, by host, method and label.
pub type Counts = BTreeMap<(String, Method, &'static str), u32>;

/// The client. Cheap to clone; clones share limits, counts and budgets.
#[derive(Clone)]
pub struct Http {
    transport: Transport,
    options: Arc<HttpOptions>,
    limits: Arc<Limits>,
    clock: Arc<dyn Clock>,
    jitter: Arc<Jitter>,
    counts: Arc<Mutex<Counts>>,
    exhausted: Arc<Mutex<HashMap<String, Timestamp>>>,
    budgets: Arc<Mutex<HashMap<String, Budget>>>,
    /// Per host, how its last request ended: `None` answered, else why not.
    last: Arc<Mutex<HashMap<String, Option<String>>>>,
    recorder: Option<Arc<Recorder>>,
}

/// What a host last said of its rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub remaining: i64,
    /// When it fills again, where the host says so.
    pub reset_at: Option<Timestamp>,
}

#[derive(Clone)]
enum Transport {
    Live(reqwest::Client),
    Recorded(Arc<Recorded>),
}

struct Limits {
    total: Semaphore,
    per_host: usize,
    hosts: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl Limits {
    fn host(&self, host: &str) -> Arc<Semaphore> {
        let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        hosts
            .entry(host.to_owned())
            .or_insert_with(|| Arc::new(Semaphore::new(self.per_host)))
            .clone()
    }
}

/// Scheme, host and port: where credentials may go.
fn origin_of(url: &str) -> Option<String> {
    reqwest::Url::parse(url)
        .ok()
        .map(|u| u.origin().ascii_serialization())
        .filter(|o| o != "null")
}

/// The host of `url` (empty when there is none): limits and counts are per host.
pub fn host_of(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default()
}

impl Http {
    /// The live client.
    pub fn live(
        options: HttpOptions,
        clock: Arc<dyn Clock>,
        jitter: Arc<Jitter>,
    ) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self::with(Transport::Live(client), options, clock, jitter))
    }

    /// Recorded answers only.
    pub fn recorded(
        recorded: Arc<Recorded>,
        options: HttpOptions,
        clock: Arc<dyn Clock>,
        jitter: Arc<Jitter>,
    ) -> Self {
        Self::with(Transport::Recorded(recorded), options, clock, jitter)
    }

    fn with(
        transport: Transport,
        options: HttpOptions,
        clock: Arc<dyn Clock>,
        jitter: Arc<Jitter>,
    ) -> Self {
        Http {
            transport,
            limits: Arc::new(Limits {
                total: Semaphore::new(options.max_in_flight),
                per_host: options.max_per_host,
                hosts: Mutex::default(),
            }),
            options: Arc::new(options),
            clock,
            jitter,
            counts: Arc::default(),
            exhausted: Arc::default(),
            budgets: Arc::default(),
            last: Arc::default(),
            recorder: None,
        }
    }

    /// Also write every answer into `dir` (`routes.toml` and the bodies), for `--fixtures`.
    pub fn record_into(mut self, dir: &Path) -> std::io::Result<Self> {
        self.recorder = Some(Arc::new(Recorder::create(dir)?));
        Ok(self)
    }

    /// Write the recording made so far.
    pub fn finish_recording(&self) -> std::io::Result<()> {
        match &self.recorder {
            Some(recorder) => recorder.flush(),
            None => Ok(()),
        }
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// What each host last said of its rate limit (hosts that send the headers).
    pub fn budgets(&self) -> HashMap<String, Budget> {
        self.budgets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Per host, how its last request ended (after retries): `None` it answered, else why it
    /// did not (no connection, a timeout, a 429 or 5xx, its budget spent).
    pub fn last_results(&self) -> HashMap<String, Option<String>> {
        self.last.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The requests sent so far.
    pub fn counts(&self) -> Counts {
        self.counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Send `request`, with retries, following redirects if it asks for that.
    pub async fn send(&self, request: Request) -> Result<Response, FetchError> {
        let mut url = request.url.clone();
        let origin = origin_of(&url);
        let mut https = url.starts_with("https://");
        for _ in 0..=MAX_REDIRECTS {
            let parsed = reqwest::Url::parse(&url)
                .map_err(|e| FetchError::Refused(format!("{url}: {e}")))?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(FetchError::Refused(format!("{url} is not a web address")));
            }
            if https && parsed.scheme() == "http" {
                return Err(FetchError::Refused(format!(
                    "a redirect from https to {url}"
                )));
            }
            https = parsed.scheme() == "https";
            // the credentials belong to the origin the request was made for
            let authorization = (origin_of(&url) == origin)
                .then(|| request.authorization.clone())
                .flatten();
            let response = self.with_retries(&request, &url, authorization).await?;
            let redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
            if !(redirect && request.follow_redirects) {
                return Ok(response);
            }
            let Some(location) = response.header("location") else {
                return Ok(response);
            };
            url = parsed
                .join(location)
                .map_err(|e| FetchError::Refused(format!("redirect to {location}: {e}")))?
                .to_string();
        }
        Err(FetchError::Refused(format!(
            "more than {MAX_REDIRECTS} redirects from {}",
            request.url
        )))
    }

    async fn with_retries(
        &self,
        request: &Request,
        url: &str,
        authorization: Option<Secret>,
    ) -> Result<Response, FetchError> {
        let host = host_of(url);
        let result = self.retried(request, url, authorization, &host).await;
        let failure = match &result {
            Ok(r) if matches!(r.status, 429 | 500..=599) => Some(format!("HTTP {}", r.status)),
            Ok(_) | Err(FetchError::TooLarge(_) | FetchError::Refused(_)) => None,
            Err(e) => Some(e.to_string()),
        };
        self.last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(host, failure);
        result
    }

    async fn retried(
        &self,
        request: &Request,
        url: &str,
        authorization: Option<Secret>,
        host: &str,
    ) -> Result<Response, FetchError> {
        let host = host.to_owned();
        let mut attempt = 0;
        loop {
            attempt += 1;
            if request.method == Method::Get {
                let until = self
                    .exhausted
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&host)
                    .copied();
                if let Some(until) = until.filter(|until| *until > self.clock.now()) {
                    return Err(FetchError::Exhausted { host, until });
                }
            }
            let result = self.attempt(request, url, authorization.as_ref()).await;
            if let Ok(response) = &result {
                self.note_budget(&host, response);
            }
            let wait = match &result {
                Err(FetchError::Timeout | FetchError::Connect(_)) => Some(None),
                Ok(r) if matches!(r.status, 429 | 500 | 502 | 503 | 504) => {
                    Some(retry_after(r, self.clock.now()))
                }
                _ => None,
            };
            let Some(asked) = wait else {
                return result;
            };
            if attempt >= self.options.attempts {
                return result;
            }
            let wait = match asked {
                Some(asked) if asked > self.options.max_wait => {
                    // not worth waiting for in this round: leave the host alone until then
                    self.exhaust(&host, self.clock.now() + asked.as_secs() as i64);
                    return result;
                }
                Some(asked) => asked,
                None => self.backoff(attempt),
            };
            tracing::debug!(%host, attempt, ?wait, "retrying");
            tokio::time::sleep(wait).await;
        }
    }

    /// Exponential, from 1 s, at most `max_wait`, the upper half jittered.
    fn backoff(&self, attempt: u32) -> Duration {
        let full = Duration::from_secs(1)
            .saturating_mul(1 << (attempt - 1).min(16))
            .min(self.options.max_wait);
        let half = full.as_millis() as u64 / 2;
        Duration::from_millis(half + self.jitter.below(half + 1))
    }

    fn exhaust(&self, host: &str, until: Timestamp) {
        let mut exhausted = self.exhausted.lock().unwrap_or_else(|e| e.into_inner());
        let entry = exhausted.entry(host.to_owned()).or_insert(until);
        *entry = (*entry).max(until);
    }

    /// GitHub's `x-ratelimit-*`, the IETF draft's `ratelimit-*` (Docker Hub, Forgejo).
    fn note_budget(&self, host: &str, response: &Response) {
        let number = |name: &str| {
            response.header(name).and_then(|v| {
                v.split(';')
                    .next()
                    .and_then(|n| n.trim().parse::<i64>().ok())
            })
        };
        let remaining = number("x-ratelimit-remaining").or_else(|| number("ratelimit-remaining"));
        let now = self.clock.now();
        let reset = number("x-ratelimit-reset")
            .filter(|reset| *reset > now)
            .or_else(|| number("ratelimit-reset").map(|delta| now + delta));
        let Some(remaining) = remaining else { return };
        self.budgets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                host.to_owned(),
                Budget {
                    remaining,
                    reset_at: reset,
                },
            );
        if remaining != 0 {
            return;
        }
        let until = reset.unwrap_or(now + self.options.exhausted_pause.as_secs() as i64);
        tracing::info!(%host, until = %crate::clock::rfc3339(until), "rate limit spent");
        self.exhaust(host, until);
    }

    async fn attempt(
        &self,
        request: &Request,
        url: &str,
        authorization: Option<&Secret>,
    ) -> Result<Response, FetchError> {
        let host = host_of(url);
        let host_permit = self.limits.host(&host);
        let _host = host_permit.acquire().await.expect("never closed");
        let _total = self.limits.total.acquire().await.expect("never closed");
        *self
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry((host.clone(), request.method, request.label))
            .or_default() += 1;
        let timeout = self.options.timeout;
        let response = match &self.transport {
            Transport::Live(client) => {
                live(
                    client,
                    request,
                    url,
                    authorization,
                    &self.options.agent,
                    timeout,
                )
                .await?
            }
            Transport::Recorded(recorded) => {
                match tokio::time::timeout(
                    timeout,
                    recorded.answer(request.method, url, authorization.is_some()),
                )
                .await
                {
                    Err(_) => return Err(FetchError::Timeout),
                    Ok(answer) => answer?,
                }
            }
        };
        if response.body.len() > request.max_bytes {
            return Err(FetchError::TooLarge(request.max_bytes));
        }
        if let Some(recorder) = &self.recorder {
            recorder.add(request, url, authorization.is_some(), &response);
        }
        Ok(response)
    }
}

/// `Retry-After` as seconds or as an HTTP date.
fn retry_after(response: &Response, now: Timestamp) -> Option<Duration> {
    let value = response.header("retry-after")?.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let when = chrono::DateTime::parse_from_rfc2822(value)
        .ok()?
        .timestamp();
    Some(Duration::from_secs(when.saturating_sub(now).max(0) as u64))
}

async fn live(
    client: &reqwest::Client,
    request: &Request,
    url: &str,
    authorization: Option<&Secret>,
    agent: &str,
    timeout: Duration,
) -> Result<Response, FetchError> {
    let mut builder = match request.method {
        Method::Get => client.get(url),
        Method::Head => client.head(url),
    };
    builder = builder.header(reqwest::header::USER_AGENT, agent);
    for (name, value) in &request.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    if let Some(secret) = authorization {
        let mut value = reqwest::header::HeaderValue::from_str(secret.expose())
            .map_err(|_| FetchError::Refused("an unusable credential".into()))?;
        value.set_sensitive(true);
        builder = builder.header(reqwest::header::AUTHORIZATION, value);
    }
    let mut response = tokio::time::timeout(timeout, builder.send())
        .await
        .map_err(|_| FetchError::Timeout)?
        .map_err(|e| {
            if e.is_timeout() {
                FetchError::Timeout
            } else {
                FetchError::Connect(describe(&e))
            }
        })?;
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    let max = request.max_bytes;
    if response.content_length().is_some_and(|n| n > max as u64) && request.method == Method::Get {
        return Err(FetchError::TooLarge(max));
    }
    let body = tokio::time::timeout(timeout, async {
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| FetchError::Connect(describe(&e)))?
        {
            if body.len() + chunk.len() > max {
                return Err(FetchError::TooLarge(max));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    })
    .await
    .map_err(|_| FetchError::Timeout)??;
    Ok(Response {
        status,
        headers,
        body,
        url: url.to_owned(),
    })
}

/// A reqwest error with its causes (the top level alone says only "error sending request").
fn describe(error: &reqwest::Error) -> String {
    let mut text = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

// ── Recorded answers ─────────────────────────────────────────────────────────────────────

/// Recorded answers. A request without a matching route fails like an unreachable host.
#[derive(Default)]
pub struct Recorded {
    routes: Mutex<Vec<Route>>,
    calls: Mutex<Vec<Call>>,
}

/// One recorded answer.
#[derive(Debug, Clone, Default)]
pub struct Route {
    pub method: Option<Method>,
    pub url: String,
    /// Match every URL that starts with `url`.
    pub prefix: bool,
    /// Only requests with (true) or without (false) an `Authorization` header.
    pub authorized: Option<bool>,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Answer this many requests, then let later routes answer.
    pub times: Option<usize>,
    /// Take this long (a test of timeouts).
    pub delay: Duration,
    /// Fail like an unreachable host.
    pub unreachable: bool,
}

impl Route {
    pub fn new(method: Method, url: &str, status: u16) -> Self {
        Route {
            method: Some(method),
            url: url.to_owned(),
            status,
            ..Route::default()
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers
            .push((name.to_ascii_lowercase(), value.to_owned()));
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    pub fn authorized(mut self, authorized: bool) -> Self {
        self.authorized = Some(authorized);
        self
    }

    pub fn times(mut self, times: usize) -> Self {
        self.times = Some(times);
        self
    }

    pub fn delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    pub fn prefix(mut self) -> Self {
        self.prefix = true;
        self
    }

    pub fn unreachable(mut self) -> Self {
        self.unreachable = true;
        self
    }
}

/// A request a [`Recorded`] saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub method: Method,
    pub url: String,
    pub authorized: bool,
}

impl fmt::Display for Call {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.method.as_str(), self.url)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RoutesFile {
    #[serde(default)]
    route: Vec<RouteFile>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RouteFile {
    method: Option<Method>,
    url: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    prefix: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorized: Option<bool>,
    #[serde(default = "ok")]
    status: u16,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    headers: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    /// Answer this many milliseconds late (a slow source, a stop in the middle of a round).
    #[serde(default, skip_serializing_if = "is_zero")]
    delay_ms: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn ok() -> u16 {
    200
}

impl Recorded {
    pub fn new(routes: Vec<Route>) -> Self {
        Recorded {
            routes: Mutex::new(routes),
            calls: Mutex::default(),
        }
    }

    pub fn push(&self, route: Route) {
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(route);
    }

    /// Answer with `routes` from now on (a test's sources change between rounds).
    pub fn replace(&self, routes: Vec<Route>) {
        *self.routes.lock().unwrap_or_else(|e| e.into_inner()) = routes;
    }

    /// The routes of `DIR/routes.toml`, bodies from files next to it:
    ///
    /// ```toml
    /// [[route]]
    /// method = "GET"
    /// url = "https://registry.example/v2/library/app/tags/list?n=1000"
    /// file = "bodies/0001.json"          # or body = "…"
    /// headers = { "content-type" = "application/json" }
    /// # status = 200, prefix = false, authorized = true, delay_ms = 0
    /// ```
    pub fn from_dir(dir: &Path) -> Result<Self, String> {
        let index = dir.join("routes.toml");
        let text = std::fs::read_to_string(&index)
            .map_err(|e| format!("reading {}: {e}", index.display()))?;
        let file: RoutesFile =
            toml::from_str(&text).map_err(|e| format!("parsing {}: {e}", index.display()))?;
        let mut routes = Vec::new();
        for route in file.route {
            let body = match (&route.file, route.body) {
                (Some(path), None) => std::fs::read(dir.join(path))
                    .map_err(|e| format!("reading fixture {}: {e}", path.display()))?,
                (None, Some(body)) => body.into_bytes(),
                (None, None) => Vec::new(),
                (Some(_), Some(_)) => return Err(format!("{}: file and body both set", route.url)),
            };
            routes.push(Route {
                method: route.method,
                url: route.url,
                prefix: route.prefix,
                authorized: route.authorized,
                status: route.status,
                headers: route
                    .headers
                    .into_iter()
                    .map(|(n, v)| (n.to_ascii_lowercase(), v))
                    .collect(),
                body,
                delay: Duration::from_millis(route.delay_ms),
                ..Route::default()
            });
        }
        Ok(Recorded::new(routes))
    }

    /// The requests seen so far.
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    async fn answer(
        &self,
        method: Method,
        url: &str,
        authorized: bool,
    ) -> Result<Response, FetchError> {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Call {
                method,
                url: url.to_owned(),
                authorized,
            });
        let route = {
            let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            let found = routes.iter_mut().find(|r| {
                r.method.is_none_or(|m| m == method)
                    && (if r.prefix {
                        url.starts_with(&r.url)
                    } else {
                        url == r.url
                    })
                    && r.authorized.is_none_or(|a| a == authorized)
                    && r.times != Some(0)
            });
            let Some(route) = found else {
                return Err(FetchError::Connect(format!(
                    "no recorded answer for {} {url}",
                    method.as_str()
                )));
            };
            if let Some(times) = &mut route.times {
                *times -= 1;
            }
            route.clone()
        };
        if !route.delay.is_zero() {
            tokio::time::sleep(route.delay).await;
        }
        if route.unreachable {
            return Err(FetchError::Connect(format!("{url}: recorded failure")));
        }
        Ok(Response {
            status: route.status,
            headers: route.headers,
            body: if method == Method::Head {
                Vec::new()
            } else {
                route.body
            },
            url: url.to_owned(),
        })
    }
}

/// Writes live answers as a [`Recorded`] directory. Token answers are blanked: a recording may
/// be committed as a fixture.
struct Recorder {
    dir: PathBuf,
    routes: Mutex<Vec<RouteFile>>,
}

/// The headers a replay needs; the rest (dates, cookies, tracing ids) is left out.
const RECORDED_HEADERS: [&str; 7] = [
    "content-type",
    "docker-content-digest",
    "link",
    "location",
    "www-authenticate",
    "etag",
    "retry-after",
];

impl Recorder {
    fn create(dir: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir.join("bodies"))?;
        Ok(Recorder {
            dir: dir.to_owned(),
            routes: Mutex::default(),
        })
    }

    fn add(&self, request: &Request, url: &str, authorized: bool, response: &Response) {
        let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        let known = routes.iter().any(|r| {
            r.url == url && r.method == Some(request.method) && r.authorized == Some(authorized)
        });
        if known {
            return;
        }
        let body = if request.label == "token" {
            blank_tokens(&response.body)
        } else {
            response.body.clone()
        };
        let file = (!body.is_empty()).then(|| PathBuf::from(format!("bodies/{:05}", routes.len())));
        if let Some(file) = &file {
            if let Err(e) = std::fs::write(self.dir.join(file), &body) {
                tracing::warn!("recording {url}: {e}");
                return;
            }
        }
        routes.push(RouteFile {
            method: Some(request.method),
            url: url.to_owned(),
            prefix: false,
            authorized: Some(authorized),
            status: response.status,
            headers: response
                .headers
                .iter()
                .filter(|(n, _)| RECORDED_HEADERS.contains(&n.as_str()))
                .cloned()
                .collect(),
            file,
            body: None,
            delay_ms: 0,
        });
    }

    fn flush(&self) -> std::io::Result<()> {
        let routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        let text = toml::to_string(&RoutesFile {
            route: routes
                .iter()
                .map(|r| RouteFile {
                    method: r.method,
                    url: r.url.clone(),
                    prefix: r.prefix,
                    authorized: r.authorized,
                    status: r.status,
                    headers: r.headers.clone(),
                    file: r.file.clone(),
                    body: None,
                    delay_ms: 0,
                })
                .collect(),
        })
        .map_err(std::io::Error::other)?;
        std::fs::write(self.dir.join("routes.toml"), text)
    }
}

/// A token answer with its tokens replaced.
fn blank_tokens(body: &[u8]) -> Vec<u8> {
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(serde_json::Value::Object(mut map)) => {
            for key in ["token", "access_token", "refresh_token"] {
                if map.contains_key(key) {
                    map.insert(key.into(), "recorded".into());
                }
            }
            serde_json::to_vec(&map).unwrap_or_default()
        }
        _ => Vec::new(),
    }
}
