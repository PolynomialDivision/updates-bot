//! A temporary store, a software directory and recorded registry answers: rounds through the
//! engine's public surface, on a clock the test moves.
#![allow(dead_code)]

use std::{path::PathBuf, sync::Arc, time::Duration};

use serde_json::{json, Value};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use updates_engine::{
    check::{ComponentReport, Status},
    clock::{Jitter, ManualClock},
    config::EngineConfig,
    http::{Http, HttpOptions, Method, Recorded, Route},
    registry::sha256,
    store::Store,
    Engine, RoundReport,
};

/// 2026-12-04T00:00:00Z
pub const T0: i64 = 1_796_342_400;
pub const DAY: i64 = 86_400;

pub struct Harness {
    pub dir: TempDir,
    pub clock: Arc<ManualClock>,
    pub store: Arc<Store>,
    rules: String,
}

impl Harness {
    pub fn new(rules: &str) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("software")).unwrap();
        let store = Arc::new(Store::open(&dir.path().join("state.db")).unwrap());
        Harness {
            dir,
            clock: ManualClock::at(T0),
            store,
            rules: rules.to_owned(),
        }
    }

    pub fn software(&self) -> PathBuf {
        self.dir.path().join("software")
    }

    /// Write `<stack>.json` with these components (contract 1).
    pub fn stack(&self, stack: &str, components: Value) {
        let doc = json!({"schema": 1, "stack": stack, "release": "0123456789abcdef", "components": components});
        std::fs::write(
            self.software().join(format!("{stack}.json")),
            serde_json::to_vec_pretty(&doc).unwrap(),
        )
        .unwrap();
    }

    pub fn write_raw(&self, file: &str, text: &str) {
        std::fs::write(self.software().join(file), text).unwrap();
    }

    pub fn remove(&self, file: &str) {
        std::fs::remove_file(self.software().join(file)).unwrap();
    }

    /// Close the store and open it again, as a restart does.
    pub fn restart(&mut self) {
        self.store = Arc::new(Store::open(&self.dir.path().join("state.db")).unwrap());
    }

    pub fn engine(&self, recorded: Arc<Recorded>) -> Engine {
        let (config, rules) = EngineConfig::from_toml(&self.rules).unwrap();
        let http = Http::recorded(
            recorded,
            options(),
            self.clock.clone(),
            Arc::new(Jitter::seeded(1)),
        );
        Engine::new(&config, rules, http, self.store.clone())
    }

    /// One round with `answers`.
    pub async fn round(&self, answers: &Answers) -> RoundReport {
        let recorded = Arc::new(answers.recorded());
        self.engine(recorded)
            .round(&self.software(), &CancellationToken::new())
            .await
            .unwrap()
    }
}

pub fn options() -> HttpOptions {
    HttpOptions {
        agent: "updates-bot/test".into(),
        timeout: Duration::from_secs(5),
        ..HttpOptions::default()
    }
}

pub fn component<'a>(report: &'a RoundReport, id: &str) -> &'a ComponentReport {
    report
        .components
        .iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("no component {id} in {:?}", ids(report)))
}

pub fn ids(report: &RoundReport) -> Vec<&str> {
    report.components.iter().map(|c| c.id.as_str()).collect()
}

/// `slot target` of every offer.
pub fn offers(c: &ComponentReport) -> Vec<String> {
    c.offers
        .iter()
        .map(|o| format!("{} {}", o.slot.as_str(), o.target))
        .collect()
}

/// `slot target` of every open finding.
pub fn findings(c: &ComponentReport) -> Vec<String> {
    c.findings
        .iter()
        .map(|f| format!("{} {}", f.slot.as_str(), f.target))
        .collect()
}

pub fn is_unknown(c: &ComponentReport) -> bool {
    matches!(c.status, Status::Unknown { .. })
}

pub fn is_unavailable(c: &ComponentReport) -> bool {
    matches!(c.status, Status::Unavailable { .. })
}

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
