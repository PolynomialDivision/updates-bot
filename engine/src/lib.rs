//! The detection behind updates-bot: what is deployed (the software directory house-infra's
//! deploy writes), what exists upstream (OCI registries, GitHub, Forgejo, npm), and which
//! updates are open (SQLite). No Matrix here; the bot builds its messages on [`check::Engine`]
//! and the store.
//!
//! - [`inventory`]: the software directory (contract 1).
//! - [`observed`]: devices and operating systems from Prometheus or the configuration
//!   (contract 3).
//! - [`config`]: the rules (contract 2) and the engine's settings.
//! - [`versions`]: Renovate's docker and regex versioning, and the candidates of a component.
//! - [`ranges`]: the version ranges of security advisories, read strictly.
//! - [`http`], [`registry`], [`sources`]: the network, each source behind one call.
//! - [`store`]: findings and what never changes (manifests by digest).
//! - [`advisories`]: security advisories of GitHub repositories, read daily.
//! - [`check`]: a round over every component, and the state between rounds.
//! - [`testing`]: recorded answers for tests (the engine's and the bot's).

pub mod advisories;
pub mod check;
pub mod clock;
pub mod config;
pub mod http;
pub mod inventory;
pub mod lookup;
pub mod observed;
pub mod ranges;
pub mod registry;
pub mod sources;
pub mod store;
pub mod testing;
pub mod versions;

pub use check::{Engine, RoundReport};
pub use lookup::LookupError;
