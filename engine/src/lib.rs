//! The detection behind updates-bot: what is deployed (the software directory house-infra's
//! deploy writes), what exists upstream, and which updates are open. No Matrix here.
//!
//! - [`inventory`]: the software directory (contract 1).
//! - [`config`]: the rules (contract 2) and the engine's settings.
//! - [`versions`]: Renovate's docker and regex versioning, and the candidates of a component.

pub mod clock;
pub mod config;
pub mod inventory;
pub mod versions;
