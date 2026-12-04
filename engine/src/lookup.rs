//! What every source returns when it cannot answer, and the per-round memory that asks each
//! question once.

use std::{collections::HashMap, fmt, future::Future, hash::Hash, sync::Arc, sync::Mutex};

use tokio::sync::OnceCell;

/// Why a lookup gave no answer. The two kinds are kept apart on purpose: an outage concerns a
/// source (often many components at once) and passes; a permanent failure concerns this
/// component and needs a person (a wrong name, a tag outside the scheme). Neither changes a
/// finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupError {
    /// The source could not be asked or gave no usable answer: unreachable, timed out, rate
    /// limited, a server error, an answer that makes no sense.
    Outage { host: String, reason: String },
    /// The source answered, and the answer means this component cannot be checked.
    Permanent(String),
}

impl LookupError {
    pub fn outage(host: &str, reason: impl Into<String>) -> Self {
        LookupError::Outage {
            host: host.to_owned(),
            reason: reason.into(),
        }
    }

    pub fn permanent(reason: impl Into<String>) -> Self {
        LookupError::Permanent(reason.into())
    }
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LookupError::Outage { host, reason } => write!(f, "{host}: {reason}"),
            LookupError::Permanent(reason) => f.write_str(reason),
        }
    }
}

/// Answers by key, each computed once even when several components ask at the same time
/// (postgres is pinned in ten stacks). Failures are kept too: an unreachable source is asked
/// once per round, not once per component.
pub(crate) struct Memo<K, V> {
    cells: Mutex<HashMap<K, Arc<OnceCell<V>>>>,
}

impl<K, V> Default for Memo<K, V> {
    fn default() -> Self {
        Memo {
            cells: Mutex::default(),
        }
    }
}

impl<K: Eq + Hash, V: Clone> Memo<K, V> {
    pub(crate) async fn get<F, Fut>(&self, key: K, compute: F) -> V
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = V>,
    {
        let cell = self
            .cells
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key)
            .or_default()
            .clone();
        cell.get_or_init(compute).await.clone()
    }
}
