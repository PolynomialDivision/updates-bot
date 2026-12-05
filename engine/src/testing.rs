//! Recorded registry answers and software-directory entries for tests: the engine's own and
//! the bot's. Built in memory, nothing on the network.

use serde_json::{json, Value};

use crate::http::{Method, Recorded, Route};
use crate::registry::sha256;

/// An image pin as a component.
pub fn image(id: &str, name: &str, tag: &str, digest: &str) -> Value {
    json!({"id": id, "kind": "image", "name": name, "version": tag, "digest": digest, "runs": true})
}

pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

/// Recorded registry answers, built up per test.
#[derive(Default, Clone)]
pub struct Answers {
    routes: Vec<Route>,
}

/// The digests of one tag: its index and its linux/amd64 image.
pub struct Pushed {
    pub index: String,
    pub amd64: Option<String>,
}

impl Answers {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn route(mut self, route: Route) -> Self {
        self.routes.push(route);
        self
    }

    /// `other`'s routes after these.
    pub fn route_all(mut self, other: Answers) -> Self {
        self.routes.extend(other.routes);
        self
    }

    /// The routes, for [`Recorded::replace`].
    pub fn routes(&self) -> Vec<Route> {
        self.routes.clone()
    }

    /// GitHub's releases of `owner/name`: each tag with its page as the notes.
    pub fn releases(self, repo: &str, tags: &[&str]) -> Self {
        let list: Vec<Value> = tags
            .iter()
            .map(|t| json!({"tag_name": t, "html_url": format!("https://github.com/{repo}/releases/tag/{t}")}))
            .collect();
        self.route(
            Route::new(
                Method::Get,
                &format!("https://api.github.com/repos/{repo}/releases?per_page=100"),
                200,
            )
            .header("content-type", "application/json")
            .body(Value::Array(list).to_string()),
        )
    }

    /// A named query at the Prometheus proxy `base` (contract 3): one series per label set,
    /// with its value.
    pub fn named_query(self, base: &str, name: &str, series: &[(&[(&str, &str)], &str)]) -> Self {
        let result: Vec<Value> = series
            .iter()
            .map(|(labels, value)| {
                let metric: serde_json::Map<String, Value> = labels
                    .iter()
                    .map(|(k, v)| (k.to_string(), json!(v)))
                    .collect();
                json!({"metric": metric, "value": [1_796_342_400.0, value]})
            })
            .collect();
        let body = json!({"status": "success", "data": {"resultType": "vector", "result": result}});
        self.route(
            Route::new(Method::Get, &format!("{base}/named/{name}"), 200)
                .header("content-type", "application/json")
                .body(body.to_string()),
        )
    }

    /// GitHub's tags of `owner/name`, one page.
    pub fn github_tags(self, repo: &str, tags: &[&str]) -> Self {
        let list: Vec<Value> = tags.iter().map(|t| json!({ "name": t })).collect();
        self.route(
            Route::new(
                Method::Get,
                &format!("https://api.github.com/repos/{repo}/tags?per_page=100"),
                200,
            )
            .header("content-type", "application/json")
            .body(Value::Array(list).to_string()),
        )
    }

    pub fn recorded(&self) -> Recorded {
        Recorded::new(self.routes.clone())
    }

    /// A tag list answered without a token (Quay does that).
    pub fn tags(self, host: &str, repo: &str, tags: &[&str]) -> Self {
        let body = json!({"name": repo, "tags": tags}).to_string();
        self.route(
            Route::new(
                Method::Get,
                &format!("https://{host}/v2/{repo}/tags/list?n=1000"),
                200,
            )
            .header("content-type", "application/json")
            .body(body),
        )
    }

    /// A manifest under `reference` (a tag): HEAD with its digest, GET by digest.
    pub fn manifest(
        self,
        host: &str,
        repo: &str,
        reference: &str,
        media_type: &str,
        body: &[u8],
    ) -> Self {
        let digest = sha256(body);
        self.route(
            Route::new(
                Method::Head,
                &format!("https://{host}/v2/{repo}/manifests/{reference}"),
                200,
            )
            .header("content-type", media_type)
            .header("docker-content-digest", &digest),
        )
        .by_digest(host, repo, media_type, body)
    }

    /// A manifest only by its digest (a child of an index, or an old pin).
    pub fn by_digest(self, host: &str, repo: &str, media_type: &str, body: &[u8]) -> Self {
        let digest = sha256(body);
        self.route(
            Route::new(
                Method::Get,
                &format!("https://{host}/v2/{repo}/manifests/{digest}"),
                200,
            )
            .header("content-type", media_type)
            .body(body.to_vec()),
        )
    }

    pub fn blob(self, host: &str, repo: &str, body: &[u8]) -> Self {
        let digest = sha256(body);
        self.route(
            Route::new(
                Method::Get,
                &format!("https://{host}/v2/{repo}/blobs/{digest}"),
                200,
            )
            .body(body.to_vec()),
        )
    }

    /// `tag` as a multi-platform index whose linux/amd64 image is built from `build` (a
    /// different `build` is a different image), with an arm64 image and an attestation; with
    /// `amd64: false` the index has no amd64 image.
    pub fn push(
        self,
        host: &str,
        repo: &str,
        tag: &str,
        build: &str,
        amd64: bool,
    ) -> (Self, Pushed) {
        let config = amd64_config(build);
        let child = image_manifest(&config);
        let arm = image_manifest(&config_blob("linux", "arm64", &[], build));
        let mut platforms = vec![("linux", "arm64", sha256(&arm))];
        if amd64 {
            platforms.push(("linux", "amd64", sha256(&child)));
        }
        let index = image_index(&platforms);
        let pushed = Pushed {
            index: sha256(&index),
            amd64: amd64.then(|| sha256(&child)),
        };
        let answers = self
            .manifest(host, repo, tag, OCI_INDEX, &index)
            .by_digest(host, repo, OCI_MANIFEST, &child)
            .blob(host, repo, &config);
        (answers, pushed)
    }

    /// The same amd64 image under a new index (new attestations, another architecture).
    pub fn repush_index(
        self,
        host: &str,
        repo: &str,
        tag: &str,
        build: &str,
        extra: &str,
    ) -> (Self, Pushed) {
        let config = amd64_config(build);
        let child = image_manifest(&config);
        let other = image_manifest(&config_blob("linux", "riscv64", &[], extra));
        let index = image_index(&[
            ("linux", "amd64", sha256(&child)),
            ("linux", "riscv64", sha256(&other)),
        ]);
        let pushed = Pushed {
            index: sha256(&index),
            amd64: Some(sha256(&child)),
        };
        (
            self.manifest(host, repo, tag, OCI_INDEX, &index)
                .by_digest(host, repo, OCI_MANIFEST, &child)
                .blob(host, repo, &config),
            pushed,
        )
    }
}

/// The configuration of the linux/amd64 image built from `build`, with a source label.
pub fn amd64_config(build: &str) -> Vec<u8> {
    config_blob(
        "linux",
        "amd64",
        &[(
            "org.opencontainers.image.source",
            "https://github.com/example/app",
        )],
        build,
    )
}

pub fn config_blob(os: &str, arch: &str, labels: &[(&str, &str)], build: &str) -> Vec<u8> {
    let labels: serde_json::Map<String, Value> = labels
        .iter()
        .map(|(k, v)| ((*k).to_owned(), Value::String((*v).to_owned())))
        .collect();
    json!({
        "architecture": arch,
        "os": os,
        "config": {"Labels": labels},
        "rootfs": {"type": "layers", "diff_ids": [sha256(build.as_bytes())]},
        "history": [{"created_by": build}]
    })
    .to_string()
    .into_bytes()
}

pub fn image_manifest(config: &[u8]) -> Vec<u8> {
    json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha256(config), "size": config.len()},
        "layers": []
    })
    .to_string()
    .into_bytes()
}

pub fn image_index(platforms: &[(&str, &str, String)]) -> Vec<u8> {
    let mut manifests: Vec<Value> = platforms
        .iter()
        .map(|(os, arch, digest)| {
            json!({"mediaType": OCI_MANIFEST, "digest": digest, "size": 100, "platform": {"os": os, "architecture": arch}})
        })
        .collect();
    // an attestation, as BuildKit adds them
    manifests.push(json!({
        "mediaType": OCI_MANIFEST,
        "digest": sha256(b"attestation"),
        "size": 100,
        "platform": {"os": "unknown", "architecture": "unknown"},
        "annotations": {"vnd.docker.reference.type": "attestation-manifest"}
    }));
    json!({"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": manifests})
        .to_string()
        .into_bytes()
}
