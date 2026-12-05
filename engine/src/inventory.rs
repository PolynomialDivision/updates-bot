//! What is deployed: the software directory house-infra's deploy writes, one `<stack>.json` per
//! deployed stack (contract 1).
//!
//! Files are replaced atomically. What the directory says:
//! - a valid file: the stack's components;
//! - no file (the directory readable): the stack is not deployed; the store keeps its state
//!   for a while without checking or counting it;
//! - a file that cannot be read or used, or a higher `schema`: "inventory stale"; the store
//!   keeps the last known state and goes on checking it.
//!
//! [`read_dir`] says which stacks it could read and which not. Ids are opaque, the part before
//! the first `/` is the stack (`cloud/house-sync/Dockerfile:docker.io/library/rust`). Unknown
//! fields are ignored; a higher `schema` is refused with a message that says so.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

use serde::Deserialize;

/// The schema this reader understands.
pub const SCHEMA: u32 = 1;

/// A stack file larger than this is refused (a deployed stack lists a dozen components).
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// One deployed component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// `<stack>/<key>`, stable across updates.
    pub id: String,
    pub stack: String,
    pub what: Deployed,
}

/// What a component is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deployed {
    /// An image pin: the name as the pin writes it, the tag, the pinned digest.
    Image {
        name: String,
        tag: String,
        digest: Option<String>,
        /// Whether a container of the release runs it (else it is a base of a local build).
        runs: bool,
    },
    /// A module built into an image (a Caddy plugin, an Etherpad plugin).
    Package {
        datasource: String,
        name: String,
        version: String,
    },
    /// A source checkout built into an image.
    Source { repository: String, commit: String },
    /// A device or operating system (contract 3, [`crate::observed`]): its entry's id, the
    /// name people read, the version it reports.
    Observed {
        entry: String,
        name: String,
        version: String,
    },
}

impl Component {
    /// An image's or package's name, a source's repository, a device's display name.
    pub fn name(&self) -> &str {
        match &self.what {
            Deployed::Image { name, .. }
            | Deployed::Package { name, .. }
            | Deployed::Observed { name, .. } => name,
            Deployed::Source { repository, .. } => repository,
        }
    }

    /// The name rules match: [`Component::name`], and an observed component's id
    /// (`host/<id>[/<device>]`, contract 3).
    pub fn rule_name(&self) -> &str {
        match &self.what {
            Deployed::Observed { .. } => &self.id,
            _ => self.name(),
        }
    }

    /// The installed version: a tag, a package version or a commit.
    pub fn version(&self) -> &str {
        match &self.what {
            Deployed::Image { tag, .. } => tag,
            Deployed::Package { version, .. } => version,
            Deployed::Source { commit, .. } => commit,
            Deployed::Observed { version, .. } => version,
        }
    }

    pub fn kind(&self) -> &'static str {
        match &self.what {
            Deployed::Image { .. } => "image",
            Deployed::Package { .. } => "package",
            Deployed::Source { .. } => "source",
            Deployed::Observed { .. } => "observed",
        }
    }
}

/// A stack file that could be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stack {
    pub stack: String,
    pub release: String,
    pub components: Vec<Component>,
}

/// One stack in the directory, or why it could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackRead {
    Read(Stack),
    Unreadable { stack: String, reason: String },
}

/// The directory as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventory {
    pub stacks: Vec<StackRead>,
}

/// The directory itself could not be listed: nothing is known this time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirError(pub String);

impl std::fmt::Display for DirError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Read every `<stack>.json` in `dir`. Files whose names start with a dot (a deploy's
/// temporary file before its rename) and other extensions are skipped.
pub fn read_dir(dir: &Path) -> Result<Inventory, DirError> {
    let entries =
        fs::read_dir(dir).map_err(|e| DirError(format!("cannot list {}: {e}", dir.display())))?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| DirError(format!("cannot list {}: {e}", dir.display())))?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        // the observed components' ids start with host/ (contract 3)
        if name == format!("{}.json", crate::observed::HOST) {
            tracing::warn!("{name} is skipped: the stack name is kept for observed components");
            continue;
        }
        paths.push(path);
    }
    paths.sort();
    let stacks = paths
        .iter()
        .map(|path| {
            let stack = path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            match read_file(path, &stack) {
                Ok(read) => StackRead::Read(read),
                Err(reason) => StackRead::Unreadable { stack, reason },
            }
        })
        .collect();
    Ok(Inventory { stacks })
}

#[derive(Deserialize)]
struct FileDoc {
    schema: u32,
    stack: String,
    release: String,
    components: Vec<ComponentDoc>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum ComponentDoc {
    Image {
        id: String,
        name: String,
        version: String,
        digest: Option<String>,
        #[serde(default = "yes")]
        runs: bool,
    },
    Package {
        id: String,
        datasource: String,
        name: String,
        version: String,
    },
    Source {
        id: String,
        repository: String,
        commit: String,
    },
}

fn yes() -> bool {
    true
}

fn read_file(path: &Path, stack: &str) -> Result<Stack, String> {
    let size = fs::metadata(path)
        .map_err(|e| format!("cannot read: {e}"))?
        .len();
    if size > MAX_FILE_BYTES {
        return Err(format!("larger than {MAX_FILE_BYTES} bytes"));
    }
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read: {e}"))?;
    // the schema first, so that a newer file is refused for what it is
    #[derive(Deserialize)]
    struct Schema {
        schema: Option<u32>,
    }
    let schema = serde_json::from_str::<Schema>(&text)
        .map_err(|e| format!("not valid JSON: {e}"))?
        .schema;
    match schema {
        Some(SCHEMA) => {}
        Some(n) if n > SCHEMA => {
            return Err(format!(
                "schema {n} is newer than this engine reads ({SCHEMA}): update updates-bot"
            ))
        }
        Some(n) => {
            return Err(format!(
                "schema {n} is not one this engine reads ({SCHEMA})"
            ))
        }
        None => return Err("no schema".into()),
    }
    let doc: FileDoc = serde_json::from_str(&text).map_err(|e| format!("not contract 1: {e}"))?;
    debug_assert_eq!(doc.schema, SCHEMA);
    if doc.stack != stack {
        return Err(format!(
            "names the stack {:?}, its file name says {stack:?}",
            doc.stack
        ));
    }
    let mut seen = HashSet::new();
    let mut components = Vec::new();
    for component in doc.components {
        let (id, what) = match component {
            ComponentDoc::Image {
                id,
                name,
                version,
                digest,
                runs,
            } => {
                if let Some(d) = &digest {
                    if !is_digest(d) {
                        return Err(format!("{id}: {d:?} is not a sha256 digest"));
                    }
                }
                (
                    id,
                    Deployed::Image {
                        name,
                        tag: version,
                        digest,
                        runs,
                    },
                )
            }
            ComponentDoc::Package {
                id,
                datasource,
                name,
                version,
            } => (
                id,
                Deployed::Package {
                    datasource,
                    name,
                    version,
                },
            ),
            ComponentDoc::Source {
                id,
                repository,
                commit,
            } => {
                if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("{id}: {commit:?} is not a 40-hex commit"));
                }
                (id, Deployed::Source { repository, commit })
            }
        };
        if !id
            .strip_prefix(stack)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|key| !key.is_empty())
        {
            return Err(format!("component id {id:?} is not {stack}/<key>"));
        }
        if !seen.insert(id.clone()) {
            return Err(format!("component id {id:?} twice"));
        }
        let what_ok = match &what {
            Deployed::Image { name, tag, .. } => !name.is_empty() && !tag.is_empty(),
            Deployed::Package {
                datasource,
                name,
                version,
            } => !datasource.is_empty() && !name.is_empty() && !version.is_empty(),
            Deployed::Source { repository, .. } => !repository.is_empty(),
            // never read from a file
            Deployed::Observed { .. } => false,
        };
        if !what_ok {
            return Err(format!("component {id:?} has an empty field"));
        }
        components.push(Component {
            id,
            stack: stack.to_owned(),
            what,
        });
    }
    Ok(Stack {
        stack: doc.stack,
        release: doc.release,
        components,
    })
}

pub(crate) fn is_digest(d: &str) -> bool {
    d.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}
