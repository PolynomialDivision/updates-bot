//! A temporary store, a software directory and recorded registry answers: rounds through the
//! engine's public surface, on a clock the test moves.
#![allow(dead_code)]

use std::{path::PathBuf, sync::Arc, time::Duration};

use serde_json::{json, Value};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
pub use updates_engine::testing::*;
use updates_engine::{
    check::{ComponentReport, Status},
    clock::{Jitter, ManualClock},
    config::EngineConfig,
    http::{Http, HttpOptions, Recorded},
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

    /// Another configuration from the next round on.
    pub fn set_rules(&mut self, rules: &str) {
        self.rules = rules.to_owned();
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
