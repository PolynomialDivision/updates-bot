//! The version ranges of security advisories, read strictly.
//!
//! A repository advisory names, per package, `vulnerable_version_range` and `patched_versions`
//! as free text. Whatever this module reads becomes a statement the bot may wake people up for,
//! so it knows a small grammar and calls everything else ambiguous:
//!
//! ```text
//! range    := clause ("," clause)*
//! clause   := op version
//! op       := "<" | "<=" | ">" | ">=" | "≤" | "≥"
//! patched  := "" | version ("," version)* | (">=" | "≥") version
//! version  := ["v"] number ("." number){0,3}        numbers only: no -rc, no .x, no words
//! ```
//!
//! and four forms of it, decided by the directions of the clauses:
//!
//! - one bound (`< 1.37.0`, `<= 2026.5.8`, `>= 0.3.0`), or one lower and one upper bound in
//!   either order (`>= 2021.3.1, < 2025.10.4`): an interval. At most one fixed version, and it
//!   must fit: `< U` is fixed in exactly U, `<= U` in a version above U; a lower bound alone
//!   with a fixed version P is the interval up to P.
//! - several upper bounds (`< 19.0.13, < 20.0.11, < 21.0.3`): one branch each, paired in order
//!   with as many fixed versions (Nextcloud's form). A branch holds the versions of its fixed
//!   version's series (`19.0.x`), not everything below it: `< 21.0.3` does not make 20.0.12
//!   vulnerable when 20.0.11 fixed the 20.0 branch.
//! - several lower bounds (`>= 25.0.0, >= 26.0.0`): one branch each, from the bound up to the
//!   fixed version paired with it (GitHub's form for "affected since", Nextcloud again).
//! - anything else (a bare version, `=>`, a hyphen range, `<=latest`, `2.6.x`, `12.0-RC5`, two
//!   lower bounds and an upper one, a missing comma, a fixed version that does not fit): ambiguous,
//!   with the reason.
//!
//! An advisory may list a package several times (authentik: `<= 2026.5.8` fixed in 2026.5.9,
//! and `<= 2026.8.6` fixed in 2026.8.7); then each entry is a branch the same way, and the
//! branches of all entries are read together ([`Ranges::of`]).
//!
//! What a version is then ([`Ranges::verdict`]): inside a branch (affected, with that branch's
//! fixed version), clearly outside (not affected: past every branch and its fix, in a branch's
//! series at or after its fix, or below explicit lower bounds), or neither (unclear: a version
//! between the branches the advisory names, older than all of them, or after a branch's end but
//! before its fix: `<= 1.129.0` fixed in 3.0.0 says nothing of 2.0.0). Unclear is never
//! "affected".
//!
//! An installed version may be shorter than a bound (`12.4`, a series pointer, against
//! `12.4.2`): a comparison that depends on the missing part is undecided, never guessed.

use std::{cmp::Ordering, fmt};

/// A version as advisories and applications number it: one to four numbers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AppVersion(Vec<u64>);

impl AppVersion {
    /// At most this many numbers (Nextcloud's enterprise versions have four).
    pub const MAX_PARTS: usize = 4;

    pub fn new(parts: Vec<u64>) -> Option<AppVersion> {
        (!parts.is_empty() && parts.len() <= Self::MAX_PARTS).then_some(AppVersion(parts))
    }

    /// `1.2.3`, `v1.2.3`: numbers and dots, nothing else.
    pub fn parse(text: &str) -> Option<AppVersion> {
        let text = text
            .strip_prefix('v')
            .or_else(|| text.strip_prefix('V'))
            .unwrap_or(text);
        let mut parts = Vec::new();
        for part in text.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            parts.push(part.parse().ok()?);
        }
        AppVersion::new(parts)
    }

    pub fn parts(&self) -> &[u64] {
        &self.0
    }

    /// The series a fixed version belongs to: all but its last number (`19.0.13` → `19.0`).
    fn series(&self) -> &[u64] {
        &self.0[..self.0.len() - 1]
    }

    /// The first version of that series (`19.0.13` → `19.0.0`).
    fn series_start(&self) -> AppVersion {
        let mut parts = self.0.clone();
        *parts.last_mut().expect("never empty") = 0;
        AppVersion(parts)
    }

    fn in_series_of(&self, fixed: &AppVersion) -> bool {
        let series = fixed.series();
        self.0.len() > series.len() && self.0.starts_with(series)
    }

    /// Two versions an advisory writes: a missing number is 0 (`12.0` = `12.0.0`).
    fn cmp_written(&self, other: &AppVersion) -> Ordering {
        let n = self.0.len().max(other.0.len());
        (0..n)
            .map(|i| {
                let a = self.0.get(i).copied().unwrap_or(0);
                let b = other.0.get(i).copied().unwrap_or(0);
                a.cmp(&b)
            })
            .find(|o| o.is_ne())
            .unwrap_or(Ordering::Equal)
    }

    /// An installed version against one an advisory writes. The installed one may be shorter
    /// (a tag such as `12.4` that floats over 12.4.x): when the answer depends on a number it
    /// lacks, there is none. The written one counts missing numbers as 0.
    pub fn cmp_installed(&self, written: &AppVersion) -> Option<Ordering> {
        for i in 0..self.0.len().max(written.0.len()) {
            let b = written.0.get(i).copied().unwrap_or(0);
            let a = self.0.get(i).copied()?;
            if a != b {
                return Some(a.cmp(&b));
            }
        }
        Some(Ordering::Equal)
    }
}

impl fmt::Display for AppVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self.0.iter().map(u64::to_string).collect();
        f.write_str(&parts.join("."))
    }
}

/// One end of a branch: the version, and whether it belongs to the branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    pub version: AppVersion,
    pub inclusive: bool,
}

/// Versions the advisory calls vulnerable, and the version that fixed them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branch {
    /// Written as a lower bound (none: open below, see [`Ranges::of`]).
    pub lower: Option<End>,
    /// Written as an upper bound (none: up to the fixed version, or open above without one).
    pub upper: Option<End>,
    pub fixed: Option<AppVersion>,
}

/// One entry (package, range, patched) as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    Read(Vec<Branch>),
    Ambiguous(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Lt,
    Le,
    Gt,
    Ge,
}

impl Op {
    fn is_upper(self) -> bool {
        matches!(self, Op::Lt | Op::Le)
    }

    fn inclusive(self) -> bool {
        matches!(self, Op::Le | Op::Ge)
    }
}

#[derive(Debug, Clone)]
struct Clause {
    op: Op,
    version: AppVersion,
}

/// Read one entry: its `vulnerable_version_range` and `patched_versions` (`None`: null).
pub fn read(range: &str, patched: Option<&str>) -> Reading {
    match read_entry(range, patched.unwrap_or("")) {
        Ok(branches) => Reading::Read(branches),
        Err(why) => Reading::Ambiguous(why),
    }
}

fn read_entry(range: &str, patched: &str) -> Result<Vec<Branch>, String> {
    let clauses = clauses(range)?;
    let fixed = fixed_versions(patched)?;
    let (upper, lower): (Vec<&Clause>, Vec<&Clause>) =
        clauses.iter().partition(|c| c.op.is_upper());
    match (lower.as_slice(), upper.as_slice()) {
        ([], []) => Err("empty".into()),
        // one interval
        ([l], [u]) => {
            if l.version.cmp_written(&u.version).is_ge() {
                return Err(format!(
                    "the lower bound {} is not below the upper bound {}",
                    l.version, u.version
                ));
            }
            let fixed = one_fixed(&fixed)?;
            if let Some(f) = &fixed {
                fits_upper(u, f)?;
            }
            Ok(vec![Branch {
                lower: Some(end(l)),
                upper: Some(end(u)),
                fixed,
            }])
        }
        ([], [u]) => {
            let fixed = one_fixed(&fixed)?;
            if let Some(f) = &fixed {
                fits_upper(u, f)?;
            }
            Ok(vec![Branch {
                lower: None,
                upper: Some(end(u)),
                fixed,
            }])
        }
        ([l], []) => {
            let fixed = one_fixed(&fixed)?;
            if let Some(f) = &fixed {
                fits_lower(l, f)?;
            }
            Ok(vec![Branch {
                lower: Some(end(l)),
                upper: None,
                fixed,
            }])
        }
        // several upper bounds: one branch each, paired with the fixed versions in order
        ([], uppers) => {
            let mut uppers = uppers.to_vec();
            uppers.sort_by(|a, b| a.version.cmp_written(&b.version));
            let fixed = paired(uppers.len(), fixed)?;
            let mut branches = Vec::new();
            for (u, f) in uppers.iter().zip(fixed) {
                fits_upper(u, &f)?;
                branches.push(Branch {
                    lower: None,
                    upper: Some(end(u)),
                    fixed: Some(f),
                });
            }
            Ok(branches)
        }
        // several lower bounds: from each up to the fixed version paired with it
        (lowers, []) => {
            let mut lowers = lowers.to_vec();
            lowers.sort_by(|a, b| a.version.cmp_written(&b.version));
            let fixed = paired(lowers.len(), fixed)?;
            let mut branches = Vec::new();
            for (n, (l, f)) in lowers.iter().zip(&fixed).enumerate() {
                fits_lower(l, f)?;
                if let Some(next) = lowers.get(n + 1) {
                    if f.cmp_written(&next.version).is_gt() {
                        return Err(format!(
                            "the fixed version {f} lies beyond the next lower bound {}",
                            next.version
                        ));
                    }
                }
                branches.push(Branch {
                    lower: Some(end(l)),
                    upper: None,
                    fixed: Some(f.clone()),
                });
            }
            Ok(branches)
        }
        _ => Err(format!(
            "{} lower and {} upper bounds: which belong together is not written",
            lower.len(),
            upper.len()
        )),
    }
}

fn end(clause: &Clause) -> End {
    End {
        version: clause.version.clone(),
        inclusive: clause.op.inclusive(),
    }
}

fn one_fixed(fixed: &[AppVersion]) -> Result<Option<AppVersion>, String> {
    match fixed {
        [] => Ok(None),
        [f] => Ok(Some(f.clone())),
        more => Err(format!("{} fixed versions for one range", more.len())),
    }
}

/// As many fixed versions as branches, in order.
fn paired(branches: usize, mut fixed: Vec<AppVersion>) -> Result<Vec<AppVersion>, String> {
    if fixed.len() != branches {
        return Err(format!(
            "{branches} branches need as many fixed versions, there are {}",
            fixed.len()
        ));
    }
    fixed.sort_by(|a, b| a.cmp_written(b));
    Ok(fixed)
}

/// `< U` is fixed in exactly U; `<= U` in a version above U.
fn fits_upper(upper: &Clause, fixed: &AppVersion) -> Result<(), String> {
    let order = fixed.cmp_written(&upper.version);
    match upper.op {
        Op::Lt if order.is_eq() => Ok(()),
        Op::Le if order.is_gt() => Ok(()),
        Op::Lt => Err(format!(
            "fixed in {fixed}, but the range ends below {}",
            upper.version
        )),
        _ => Err(format!(
            "fixed in {fixed}, but the range goes up to {}",
            upper.version
        )),
    }
}

/// A lower bound's fixed version lies above it.
fn fits_lower(lower: &Clause, fixed: &AppVersion) -> Result<(), String> {
    if fixed.cmp_written(&lower.version).is_gt() {
        Ok(())
    } else {
        Err(format!(
            "fixed in {fixed}, which is not above the lower bound {}",
            lower.version
        ))
    }
}

/// The clauses of a range text, or why it is not one.
fn clauses(text: &str) -> Result<Vec<Clause>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("empty".into());
    }
    let mut clauses = Vec::new();
    for (n, item) in text.split(',').enumerate() {
        let item = item.trim();
        if item.is_empty() {
            return Err(if n == 0 {
                "starts with a comma".into()
            } else {
                "an empty part between commas".into()
            });
        }
        clauses.push(clause(item)?);
    }
    Ok(clauses)
}

fn clause(item: &str) -> Result<Clause, String> {
    const OPS: [(&str, Op); 6] = [
        ("<=", Op::Le),
        (">=", Op::Ge),
        ("≤", Op::Le),
        ("≥", Op::Ge),
        ("<", Op::Lt),
        (">", Op::Gt),
    ];
    let Some((op, rest)) = OPS
        .iter()
        .find_map(|(text, op)| item.strip_prefix(text).map(|rest| (*op, rest)))
    else {
        let first = item.chars().next().unwrap_or(' ');
        return Err(if first.is_ascii_digit() || first == 'v' {
            format!("{item:?} has no comparison: that version only, or everything up to it?")
        } else {
            format!("{item:?} does not start with <, <=, > or >=")
        });
    };
    let rest = rest.trim_start();
    if rest.starts_with(['<', '>', '=']) {
        return Err(format!("{item:?}: not an operator"));
    }
    // one version, then nothing: a second clause needs its comma
    if let Some((version, more)) = rest.split_once(char::is_whitespace) {
        return Err(format!(
            "{item:?}: {:?} after the version {version:?} (a comma missing?)",
            more.trim()
        ));
    }
    let version = AppVersion::parse(rest)
        .ok_or_else(|| format!("{rest:?} is not a version (numbers and dots only)"))?;
    Ok(Clause { op, version })
}

/// `patched_versions`: none, a list of versions, or one `>= version`.
fn fixed_versions(text: &str) -> Result<Vec<AppVersion>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let items: Vec<&str> = text.split(',').map(str::trim).collect();
    let mut fixed = Vec::new();
    for item in &items {
        let bare = match ["≥", ">="].iter().find_map(|op| item.strip_prefix(op)) {
            Some(rest) if items.len() == 1 => rest.trim_start(),
            Some(_) => {
                return Err(format!(
                    "patched {text:?}: a lower bound among several fixed versions"
                ))
            }
            None => item,
        };
        fixed.push(
            AppVersion::parse(bare).ok_or_else(|| {
                format!("patched {item:?} is not a version (numbers and dots only)")
            })?,
        );
    }
    Ok(fixed)
}

// ── beyond an entry that is not read ────────────────────────────────────────────────────

/// What can still be said of an entry that is not read (`0.84.0-1.6.1` → 1.7.0, `2.6.x` →
/// 2.7.0, branches that overlap): a version past every version it writes is not affected.
/// Only for texts of versions and operators (no words: `<=latest`, `(current release)`, `up
/// to` say nothing; a prerelease counts as its release, which comes after it), with at least
/// one fixed version, and as many fixed versions as lower bounds (`>= 1.0, >= 2.0` fixed in
/// 1.5 only leaves 2.x open).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ceiling {
    /// The highest version of the range: a version must be above it.
    pub range: AppVersion,
    /// The highest fixed version: a version must be at or past it.
    pub fixed: AppVersion,
}

/// A wildcard part (`2.6.x`): above every number.
const ANY: u64 = u64::MAX;

impl Ceiling {
    pub fn of(range: &str, patched: Option<&str>) -> Option<Ceiling> {
        let in_range = versions_in(range)?;
        let fixed = versions_in(patched.unwrap_or(""))?;
        let lowers = range.matches(['>', '≥']).count();
        if fixed.is_empty() || fixed.len() < lowers {
            return None;
        }
        // fixed versions with bounds of their own (`>= 28.0.0, >= 29.0.0` as the patched
        // text, the range in the other field): which is which is not clear
        let patched = patched.unwrap_or("");
        if patched.contains(['<', '≤']) || patched.matches(['>', '≥']).count() > 1 {
            return None;
        }
        let highest = |list: Vec<AppVersion>| list.into_iter().max_by(|a, b| a.cmp_written(b));
        let ceiling = Ceiling {
            range: highest(in_range).unwrap_or_else(|| AppVersion(vec![0])),
            fixed: highest(fixed)?,
        };
        // a lower bound the highest fix is not above (`>= 30.0.0` fixed in 30.0.0, Nextcloud,
        // 2026-12-05): the entry contradicts itself, and nothing past it is known to be fixed
        let lower_bounds = range
            .split(',')
            .map(str::trim)
            .filter(|clause| clause.starts_with(['>', '≥']))
            .filter_map(versions_in)
            .flatten();
        if let Some(lower) = highest(lower_bounds.collect()) {
            if !ceiling.fixed.cmp_written(&lower).is_gt() {
                return None;
            }
        }
        Some(ceiling)
    }

    /// Whether `version` is past everything the entry writes.
    pub fn clears(&self, version: &AppVersion) -> bool {
        version
            .cmp_installed(&self.range)
            .is_some_and(|o| o.is_gt())
            && version
                .cmp_installed(&self.fixed)
                .is_some_and(|o| o.is_ge())
    }

    /// For the possible list only, never for a confirmed verdict (U4c): past every version a
    /// text writes, words or not (`7.2.10 and below`, `<= v2.7.5 (current release)`, `all
    /// versions`, `9.+`), and at or past the highest version its patched text names. The
    /// patched text must name a version with dots: commits (`> main@4eb1003`) and no fix at
    /// all say nothing. Wrongly leaving an advisory off that list costs a line on request;
    /// the reviewer's real run had 39 of 41 possible lines that concerned nothing.
    pub fn loose(range: &str, patched: Option<&str>) -> Option<Ceiling> {
        let fixed = versions_among_words(patched.unwrap_or(""))?;
        if !fixed.iter().any(|v| v.0.len() > 1) {
            return None;
        }
        let highest = |list: Vec<AppVersion>| list.into_iter().max_by(|a, b| a.cmp_written(b));
        Some(Ceiling {
            range: highest(versions_among_words(range)?).unwrap_or_else(|| AppVersion(vec![0])),
            fixed: highest(fixed)?,
        })
    }

    /// Whether `version` is past everything the entry writes; `None` when that depends on a
    /// number it lacks (a tag `9` against 9.1.2).
    pub fn decides(&self, version: &AppVersion) -> Option<bool> {
        let above = version.cmp_installed(&self.range).map(|o| o.is_gt());
        // every version a short tag may be is at or past `12.4.0` when it is `12.4`
        let from = if version.cmp_written(&self.fixed).is_ge() {
            Some(true)
        } else {
            version.cmp_installed(&self.fixed).map(|o| o.is_ge())
        };
        match (above, from) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        }
    }
}

impl fmt::Display for Ceiling {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |v: &AppVersion| {
            v.0.iter()
                .map(|n| {
                    if *n == ANY {
                        "x".to_owned()
                    } else {
                        n.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(".")
        };
        write!(
            f,
            "above {} and from {}",
            show(&self.range),
            show(&self.fixed)
        )
    }
}

/// The versions of a text made of versions and operators only; None when it has anything
/// else.
fn versions_in(text: &str) -> Option<Vec<AppVersion>> {
    let mut versions = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_ascii_digit()
            || ((c == 'v' || c == 'V') && {
                let mut ahead = chars.clone();
                ahead.next();
                ahead.peek().is_some_and(char::is_ascii_digit)
            })
        {
            if !c.is_ascii_digit() {
                chars.next();
            }
            let mut token = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_ascii_digit() || d == '.' || (d == 'x' && token.ends_with('.')) {
                    token.push(d);
                    chars.next();
                } else {
                    break;
                }
            }
            let mut parts = Vec::new();
            for part in token.split('.') {
                parts.push(match part {
                    "x" => ANY,
                    digits if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
                        digits.parse().ok()?
                    }
                    _ => return None,
                });
            }
            // nothing may follow a wildcard
            if parts.iter().rev().skip(1).any(|p| *p == ANY) {
                return None;
            }
            // a prerelease (`12.0-RC5`, `2.0.0-rc.7`) comes before its release: past the
            // release is past it too
            let mut ahead = chars.clone();
            if ahead.next() == Some('-') && ahead.peek().is_some_and(char::is_ascii_alphabetic) {
                chars.next();
                while chars
                    .peek()
                    .is_some_and(|d| d.is_ascii_alphanumeric() || *d == '.')
                {
                    chars.next();
                }
            }
            versions.push(AppVersion::new(parts)?);
        } else if c.is_whitespace() || ",-<>=≤≥".contains(c) {
            chars.next();
        } else {
            return None;
        }
    }
    Some(versions)
}

/// The versions written in a text that may have words: numbers with dots wherever they
/// stand (`v2.7.5`, `8.1.0-beta1`, `＜0.44.3`), plain numbers only on their own (`< 9`, not
/// the `4` of a commit `4ffa26c9`, `#28706` or `rc.7`). A wildcard part (`9.x`, `9.+`,
/// `9.*`) is above every number. Counting a number too many only keeps more on the list;
/// None, for a version of more than four numbers, keeps the entry there too.
fn versions_among_words(text: &str) -> Option<Vec<AppVersion>> {
    let chars: Vec<char> = text.chars().collect();
    let wordy = |c: Option<&char>| c.is_some_and(|c| c.is_alphanumeric() || "#@_.".contains(*c));
    let mut versions = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let mut parts: Vec<String> = vec![String::new()];
        while i < chars.len() {
            let c = chars[i];
            let next = chars.get(i + 1);
            if c.is_ascii_digit() {
                parts.last_mut().expect("never empty").push(c);
            } else if c == '.' && next.is_some_and(char::is_ascii_digit) {
                parts.push(String::new());
            } else if c == '.' && next.is_some_and(|n| "xX*+".contains(*n)) {
                parts.push("x".into());
                i += 2;
                break;
            } else {
                break;
            }
            i += 1;
        }
        if parts.len() == 1 {
            // a `v` that begins a word is a version's (`v9`), any other letter a word's
            let before = match start.checked_sub(1).map(|p| chars[p]) {
                Some('v' | 'V') if !wordy(start.checked_sub(2).and_then(|p| chars.get(p))) => None,
                _ => start.checked_sub(1).and_then(|p| chars.get(p)),
            };
            let after = chars.get(i).is_some_and(|c| {
                c.is_alphanumeric()
                    || *c == '_'
                    || (*c == '.' && chars.get(i + 1).is_some_and(|n| n.is_alphanumeric()))
            });
            if wordy(before) || after {
                continue;
            }
        }
        let parts = parts
            .iter()
            .map(|p| if p == "x" { Some(ANY) } else { p.parse().ok() })
            .collect::<Option<Vec<u64>>>()?;
        versions.push(AppVersion::new(parts)?);
    }
    Some(versions)
}

// ── an advisory's branches together ─────────────────────────────────────────────────────

/// The branches of every entry of one package in one advisory, read together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ranges {
    branches: Vec<Effective>,
    /// Some end was not written but inferred (a series, a fixed version): a version outside
    /// every branch is then unclear, not unaffected, unless a rule below says otherwise.
    inferred: bool,
}

/// A branch with both ends as they apply.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Effective {
    lower: Option<End>,
    upper: Option<End>,
    fixed: Option<AppVersion>,
    /// The lower end is explicit (written, not the start of a series).
    lower_written: bool,
}

/// What an advisory says about one version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Inside a branch: vulnerable, fixed in this version (when one is named).
    Affected {
        fixed: Option<AppVersion>,
    },
    NotAffected,
    /// Neither inside a branch nor clearly outside: why.
    Unclear(String),
}

impl Ranges {
    /// The entries' branches together, or why they do not fit together. With several
    /// branches, one written as an upper bound alone holds only its fixed version's series,
    /// and every branch needs a fixed version.
    pub fn of(readings: &[Vec<Branch>]) -> Result<Ranges, String> {
        let mut all: Vec<Branch> = Vec::new();
        for branch in readings.iter().flatten() {
            if !all.contains(branch) {
                all.push(branch.clone());
            }
        }
        if all.is_empty() {
            return Err("no range".into());
        }
        let several = all.len() > 1;
        let mut inferred = false;
        let mut branches = Vec::new();
        for b in &all {
            let (lower, lower_written) = match (&b.lower, several, &b.fixed) {
                (Some(l), _, _) => (Some(l.clone()), true),
                (None, false, _) => (None, false),
                (None, true, Some(fixed)) => {
                    inferred = true;
                    (
                        Some(End {
                            version: fixed.series_start(),
                            inclusive: true,
                        }),
                        false,
                    )
                }
                (None, true, None) => {
                    return Err("several branches, and one has no fixed version".into())
                }
            };
            let upper = match (&b.upper, &b.fixed) {
                (Some(u), _) => Some(u.clone()),
                (None, Some(fixed)) => {
                    inferred = true;
                    Some(End {
                        version: fixed.clone(),
                        inclusive: false,
                    })
                }
                (None, None) => None,
            };
            branches.push(Effective {
                lower,
                upper,
                fixed: b.fixed.clone(),
                lower_written,
            });
        }
        if several {
            branches.sort_by(|a, b| {
                let low = |e: &Effective| e.lower.as_ref().map(|l| l.version.clone());
                match (low(a), low(b)) {
                    (Some(x), Some(y)) => x.cmp_written(&y),
                    (x, y) => x.is_some().cmp(&y.is_some()),
                }
            });
            for pair in branches.windows(2) {
                let (Some(upper), Some(lower)) = (&pair[0].upper, &pair[1].lower) else {
                    return Err("branches overlap".into());
                };
                let order = upper.version.cmp_written(&lower.version);
                if order.is_gt() || (order.is_eq() && upper.inclusive && lower.inclusive) {
                    return Err(format!(
                        "branches overlap (up to {} and from {})",
                        upper.version, lower.version
                    ));
                }
            }
        }
        Ok(Ranges { branches, inferred })
    }

    /// Whether `version` (installed: it may be shorter than the bounds) is vulnerable.
    pub fn verdict(&self, version: &AppVersion) -> Verdict {
        let mut undecided = false;
        for b in &self.branches {
            match contains(b, version) {
                Some(true) => {
                    return Verdict::Affected {
                        fixed: b.fixed.clone(),
                    }
                }
                Some(false) => {}
                None => undecided = true,
            }
        }
        if undecided {
            return Verdict::Unclear(format!(
                "{version} lacks a number the advisory's bounds need"
            ));
        }
        // in a branch's series, outside it: at or after its fix, or before its written lower
        // bound
        if self.branches.iter().any(|b| {
            b.fixed.as_ref().is_some_and(|f| {
                version.in_series_of(f) && (at_or_after(version, f) || below(b, version))
            })
        }) {
            return Verdict::NotAffected;
        }
        // past every branch: its upper bound and its fix
        if self.branches.iter().all(|b| {
            b.upper.as_ref().is_some_and(|u| {
                version
                    .cmp_installed(&u.version)
                    .is_some_and(|o| o.is_gt() || (o.is_eq() && !u.inclusive))
            }) && b.fixed.as_ref().is_none_or(|f| at_or_after(version, f))
        }) {
            return Verdict::NotAffected;
        }
        // before every branch, where each lower bound is written
        if self.branches.iter().all(|b| below(b, version)) {
            return Verdict::NotAffected;
        }
        // after a branch's end, before its fix (`<= 1.129.0` fixed in 3.0.0, immich): the
        // advisory does not say whether the versions between were affected (U4c review)
        for b in &self.branches {
            let (Some(upper), Some(fixed)) = (&b.upper, &b.fixed) else {
                continue;
            };
            // not comparable with the end: below the branch's lower bound (`contains` said so)
            let past_end = version
                .cmp_installed(&upper.version)
                .is_some_and(|o| o.is_gt() || (o.is_eq() && !upper.inclusive));
            if !past_end || at_or_after(version, fixed) {
                continue;
            }
            return Verdict::Unclear(match version.cmp_installed(fixed) {
                Some(_) => format!(
                    "between the range's end {} and its fix {fixed}",
                    upper.version
                ),
                None => format!("{version} lacks a number the advisory's bounds need"),
            });
        }
        if self.inferred {
            Verdict::Unclear("in none of the branches the advisory names".into())
        } else {
            Verdict::NotAffected
        }
    }

    /// For people (the snapshot of the recorded advisories): every branch.
    pub fn describe(&self) -> String {
        let parts: Vec<String> = self
            .branches
            .iter()
            .map(|b| {
                let mut words = Vec::new();
                match (&b.lower, b.lower_written) {
                    (Some(l), true) => words.push(format!(
                        "{} {}",
                        if l.inclusive { ">=" } else { ">" },
                        l.version
                    )),
                    (Some(l), false) => {
                        let series: Vec<String> = l.version.0[..l.version.0.len() - 1]
                            .iter()
                            .map(u64::to_string)
                            .collect();
                        words.push(format!("{}.x", series.join(".")));
                    }
                    (None, _) => {}
                }
                match &b.upper {
                    Some(u) => words.push(format!(
                        "{} {}",
                        if u.inclusive { "<=" } else { "<" },
                        u.version
                    )),
                    None => words.push("and later".into()),
                }
                let fixed = match &b.fixed {
                    Some(f) => format!("fixed {f}"),
                    None => "no fixed version".into(),
                };
                format!("{} ({fixed})", words.join(" "))
            })
            .collect();
        if parts.len() == 1 {
            parts[0].clone()
        } else {
            format!("{} branches: {}", parts.len(), parts.join("; "))
        }
    }
}

/// Whether `version` is at or after `fixed`, whatever numbers it lacks: a tag `12.4` floats
/// over 12.4.x, every one of which is at or after 12.4.0.
fn at_or_after(version: &AppVersion, fixed: &AppVersion) -> bool {
    version.cmp_written(fixed).is_ge()
}

/// Whether `version` lies before the branch's written lower bound.
fn below(branch: &Effective, version: &AppVersion) -> bool {
    branch.lower_written
        && branch.lower.as_ref().is_some_and(|l| {
            version
                .cmp_installed(&l.version)
                .is_some_and(|o| o.is_lt() || (o.is_eq() && !l.inclusive))
        })
}

/// Whether `version` lies in the branch; `None` when that depends on a number it lacks.
fn contains(branch: &Effective, version: &AppVersion) -> Option<bool> {
    if let Some(lower) = &branch.lower {
        let order = version.cmp_installed(&lower.version)?;
        if order.is_lt() || (order.is_eq() && !lower.inclusive) {
            return Some(false);
        }
    }
    if let Some(upper) = &branch.upper {
        let order = version.cmp_installed(&upper.version)?;
        if order.is_gt() || (order.is_eq() && !upper.inclusive) {
            return Some(false);
        }
    }
    Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> AppVersion {
        AppVersion::parse(text).unwrap()
    }

    fn verdict(range: &str, patched: &str, version: &str) -> Verdict {
        let Reading::Read(branches) = read(range, Some(patched)) else {
            panic!("{range:?} / {patched:?} is ambiguous");
        };
        Ranges::of(&[branches]).unwrap().verdict(&v(version))
    }

    fn affected(fixed: &str) -> Verdict {
        Verdict::Affected {
            fixed: Some(v(fixed)),
        }
    }

    fn ambiguous(range: &str, patched: &str) -> String {
        match read(range, Some(patched)) {
            Reading::Ambiguous(why) => why,
            Reading::Read(b) => panic!("{range:?} read as {b:?}"),
        }
    }

    #[test]
    fn one_bound() {
        assert_eq!(verdict("< 1.37.0", "1.37.0", "1.36.9"), affected("1.37.0"));
        assert_eq!(
            verdict("< 1.37.0", "1.37.0", "1.37.0"),
            Verdict::NotAffected
        );
        assert_eq!(verdict("<=1.37.3", "1.37.4", "1.37.3"), affected("1.37.4"));
        assert_eq!(
            verdict("<=1.37.3", "1.37.4", "1.37.4"),
            Verdict::NotAffected
        );
        assert_eq!(verdict("≤ 1.36.0 ", "1.36.1", "0.9"), affected("1.36.1"));
        assert_eq!(
            verdict("<= 3.0.3", "", "3.0.0"),
            Verdict::Affected { fixed: None }
        );
        // a lower bound alone reaches up to its fixed version
        assert_eq!(verdict(">= 25.0.1", "25.0.3", "25.0.2"), affected("25.0.3"));
        assert_eq!(
            verdict(">= 25.0.1", "25.0.3", "25.0.3"),
            Verdict::NotAffected
        );
        assert_eq!(
            verdict(">= 25.0.1", "25.0.3", "25.0.0"),
            Verdict::NotAffected
        );
        assert_eq!(
            verdict(">=10.8.0", "", "12.4"),
            Verdict::Affected { fixed: None }
        );
    }

    #[test]
    fn an_interval_in_either_order() {
        for range in [">= 1.33.0, <= 1.37.3", "<= 1.37.3, >= 1.33.0"] {
            assert_eq!(verdict(range, "1.37.4", "1.33.0"), affected("1.37.4"));
            assert_eq!(verdict(range, "1.37.4", "1.32.9"), Verdict::NotAffected);
            assert_eq!(verdict(range, "1.37.4", "1.37.4"), Verdict::NotAffected);
        }
        assert_eq!(
            verdict("< 10.11.10, > 10.9.0", "10.11.10", "10.9.0"),
            Verdict::NotAffected
        );
        assert_eq!(
            verdict("< 10.11.10, > 10.9.0", "10.11.10", "10.9.1"),
            affected("10.11.10")
        );
    }

    /// After the range's end and before its fix nothing is said: possible, not nothing (U4c).
    #[test]
    fn between_the_end_and_the_fix_is_unclear() {
        let gap = |range: &str, patched: &str, version: &str| matches!(verdict(range, patched, version), Verdict::Unclear(why) if why.contains("between the range's end"));
        // immich: `<= 1.129.0` fixed in v3.0.0
        assert_eq!(verdict("<= 1.129.0", "3.0.0", "1.129.0"), affected("3.0.0"));
        assert!(gap("<= 1.129.0", "3.0.0", "1.130.0"));
        assert!(gap("<= 1.129.0", "3.0.0", "2.7.5"));
        assert_eq!(
            verdict("<= 1.129.0", "3.0.0", "3.0.0"),
            Verdict::NotAffected
        );
        assert_eq!(
            verdict("<= 1.129.0", "3.0.0", "3.4.2"),
            Verdict::NotAffected
        );
        // an interval: below its lower bound stays nothing
        let range = ">= 1.0.0, <= 1.4.0";
        assert_eq!(verdict(range, "2.0.0", "0.9.0"), Verdict::NotAffected);
        assert!(gap(range, "2.0.0", "1.5.0"));
        assert_eq!(verdict(range, "2.0.0", "2.0.0"), Verdict::NotAffected);
        // in the fix's series too
        assert!(gap(">= 1.2.0, <= 1.2.3", "1.2.5", "1.2.4"));
        assert_eq!(
            verdict(">= 1.2.0, <= 1.2.3", "1.2.5", "1.2.5"),
            Verdict::NotAffected
        );
        // `< U` fixed in U has no gap
        assert_eq!(
            verdict("< 1.37.0", "1.37.0", "1.37.0"),
            Verdict::NotAffected
        );
        // a version too short to say, unless every version it may be is past the fix
        assert!(matches!(
            verdict("<= 2.7.5", "3.0.1", "3"),
            Verdict::Unclear(why) if why.contains("lacks a number")
        ));
        assert_eq!(verdict("<= 2.7.5", "3.0.0", "3"), Verdict::NotAffected);
    }

    #[test]
    fn branches_of_upper_bounds_hold_their_series() {
        let (range, patched) = ("< 19.0.13, < 20.0.11, < 21.0.3", "19.0.13, 20.0.11, 21.0.3");
        assert_eq!(verdict(range, patched, "20.0.10"), affected("20.0.11"));
        // the literal "< 21.0.3" would say vulnerable: the 20.0 branch is fixed
        assert_eq!(verdict(range, patched, "20.0.12"), Verdict::NotAffected);
        assert_eq!(verdict(range, patched, "21.0.3"), Verdict::NotAffected);
        assert_eq!(verdict(range, patched, "35.0.3"), Verdict::NotAffected);
        // older than every branch, or between them: the advisory does not say
        assert!(matches!(
            verdict(range, patched, "18.0.5"),
            Verdict::Unclear(_)
        ));
        assert!(matches!(
            verdict("< 1.2.9, < 1.4.5", "1.2.9, 1.4.5", "1.3.0"),
            Verdict::Unclear(_)
        ));
        // below the highest fix, in none of the series named (27.0 against 26.0 and 27.1)
        assert!(matches!(
            verdict("< 26.0.13, < 27.1.8", "26.0.13, 27.1.8", "27.0.5"),
            Verdict::Unclear(_)
        ));
        assert_eq!(
            verdict("< 26.0.13, < 27.1.8", "26.0.13, 27.1.8", "27.1.8"),
            Verdict::NotAffected
        );
        assert_eq!(
            verdict("< 26.0.13, < 27.1.8", "26.0.13, 27.1.8", "27.2.0"),
            Verdict::NotAffected
        );
        // the order of the text does not matter
        assert_eq!(
            verdict("< 21.0.3, < 19.0.13", "19.0.13, 21.0.3", "19.0.1"),
            affected("19.0.13")
        );
    }

    #[test]
    fn branches_of_lower_bounds_reach_their_fixed_version() {
        let (range, patched) = (">= 25.0.0, >= 26.0.0, >= 27.0.0", "25.0.13, 26.0.8, 27.1.3");
        assert_eq!(verdict(range, patched, "27.0.5"), affected("27.1.3"));
        assert_eq!(verdict(range, patched, "26.0.7"), affected("26.0.8"));
        assert_eq!(verdict(range, patched, "26.0.8"), Verdict::NotAffected);
        assert_eq!(verdict(range, patched, "24.0.9"), Verdict::NotAffected);
        assert_eq!(verdict(range, patched, "28.0.0"), Verdict::NotAffected);
    }

    #[test]
    fn several_entries_are_branches() {
        let entries: Vec<Vec<Branch>> = [("<= 2026.5.8", "2026.5.9"), ("<= 2026.8.6", "2026.8.7")]
            .iter()
            .map(|(r, p)| match read(r, Some(p)) {
                Reading::Read(b) => b,
                Reading::Ambiguous(why) => panic!("{why}"),
            })
            .collect();
        let ranges = Ranges::of(&entries).unwrap();
        assert_eq!(ranges.verdict(&v("2026.8.6")), affected("2026.8.7"));
        assert_eq!(ranges.verdict(&v("2026.5.8")), affected("2026.5.9"));
        // the 2026.5 branch is fixed in 2026.5.9: "<= 2026.8.6" alone would say otherwise
        assert_eq!(ranges.verdict(&v("2026.5.10")), Verdict::NotAffected);
        assert_eq!(ranges.verdict(&v("2026.8.7")), Verdict::NotAffected);
        assert_eq!(ranges.verdict(&v("2026.11.0")), Verdict::NotAffected);
        assert!(matches!(
            ranges.verdict(&v("2026.2.4")),
            Verdict::Unclear(_)
        ));
    }

    #[test]
    fn a_short_installed_version_is_not_guessed() {
        assert!(matches!(
            verdict("< 12.4.2", "12.4.2", "12.4"),
            Verdict::Unclear(_)
        ));
        assert_eq!(
            verdict("< 10.11.10", "10.11.10", "12.4"),
            Verdict::NotAffected
        );
        assert_eq!(verdict("< 12.0", "12.0", "12.4"), Verdict::NotAffected);
        assert_eq!(verdict("< 12.0", "12.0", "11"), affected("12.0"));
    }

    #[test]
    fn what_is_refused_says_why() {
        for (range, patched, says) in [
            ("1.7.0", "1.7.1", "no comparison"),
            ("0.84.0-1.6.1", "1.7.0", "no comparison"),
            ("<=latest", "", "not a version"),
            ("2.6.x", "2.7.0", "no comparison"),
            ("<= 12.0-RC5", "12.0", "not a version"),
            ("> main@4ffa26c9", "", "not a version"),
            ("=> 34.0.0", "34.0.2", "does not start with"),
            (
                ">= 32.0.0, => 34.0.0",
                "32.0.13, 34.0.2",
                "does not start with",
            ),
            (">= 19.0.0 >= 20.0.0", "19.0.13, 20.0.11", "a comma missing"),
            ("<= v2.7.5 (current release)", "2.7.6", "a comma missing"),
            (
                "< 21.0.0, >= 21.0.0, >= 22.0.0",
                "21.0.9, 22.2.10",
                "which belong together",
            ),
            ("< 19.0.13, < 20.0.11", "19.0.13", "as many fixed versions"),
            ("< 1.2.0", "1.2.1", "ends below"),
            ("<= 1.2.0", "1.2.0", "goes up to"),
            (">= 3.0.0", "2.9.0", "not above"),
            ("< 1.0", "1.0, 2.0", "2 fixed versions for one range"),
            ("<= 2.7.5", "None", "not a version"),
            (
                ">= 28.0.0",
                ">= 28.0.1, >= 29.0.1",
                "a lower bound among several",
            ),
            ("", "", "empty"),
            (", < 1.0", "1.0", "starts with a comma"),
            ("< 1.0,", "1.0", "an empty part"),
            (">= 2.0, < 1.0", "1.0", "not below"),
            ("< 1.2.3.4.5", "1.2.3.4.5", "not a version"),
            (">= 1.0.0, >= 2.0.0", "1.5.0, 2.0.0", "not above"),
            (
                ">= 1.0.0, >= 2.0.0",
                "2.1.0, 2.2.0",
                "beyond the next lower bound",
            ),
        ] {
            let why = ambiguous(range, patched);
            assert!(why.contains(says), "{range:?} / {patched:?}: {why}");
        }
    }

    #[test]
    fn branches_that_overlap_are_refused() {
        let entries = [
            vec![Branch {
                lower: None,
                upper: Some(End {
                    version: v("2.0.5"),
                    inclusive: false,
                }),
                fixed: Some(v("2.0.5")),
            }],
            vec![Branch {
                lower: Some(End {
                    version: v("1.0"),
                    inclusive: true,
                }),
                upper: Some(End {
                    version: v("2.0.3"),
                    inclusive: false,
                }),
                fixed: Some(v("2.0.3")),
            }],
        ];
        assert!(Ranges::of(&entries).unwrap_err().contains("overlap"));
    }

    #[test]
    fn past_everything_an_unread_entry_writes() {
        // a lower bound that its fix is not above says nothing past it
        assert_eq!(
            Ceiling::of(
                ">= 28.0.0, >= 29.0.0, >= 30.0.0",
                Some("28.0.10, 29.0.7, 30.0.0")
            ),
            None
        );
        let clears = |range: &str, patched: &str, version: &str| {
            Ceiling::of(range, Some(patched)).is_some_and(|c| c.clears(&v(version)))
        };
        assert!(clears("0.84.0-1.6.1", "1.7.0", "1.13.0"));
        assert!(!clears("0.84.0-1.6.1", "1.7.0", "1.6.5"));
        assert!(clears("2.6.x", "2.7.0", "3.4.2"));
        assert!(!clears("2.6.x", "2.7.0", "2.6.99"));
        assert!(clears(">= 2021.3.1, < 2025.8.6", "2025.8.6", "2026.8.7"));
        assert!(clears("<= 12.0-RC5", "12.0", "12.4"));
        assert!(!clears("<= 12.0-RC5", "12.0", "12.0"));
        assert!(clears(
            ">= 1.15.0, >= 1.16.0",
            "1.15.4, 1.16.3, 2.0.0-rc.7",
            "2.0.0"
        ));
        // words say nothing; no fixed version, or fewer than lower bounds, neither
        assert!(!clears("<=latest", "v3.0.0", "9.9.9"));
        assert!(!clears("<= v2.7.5 (current release)", "v3.0.0", "9.9.9"));
        assert!(!clears("<= v3.1.0", "None", "9.9.9"));
        assert!(!clears("> 2.6.2", "", "9.9.9"));
        assert!(!clears(">= 1.0.0, >= 2.0.0", "1.5.0", "9.9.9"));
        assert!(clears(
            ">= 19.0.0 >= 20.0.0, >= 21.0.0",
            "19.0.13, 20.0.14, 21.0.9",
            "35.0.3"
        ));
        // a short version is not guessed
        assert!(!clears("1.7.0", "1.8.0", "1.8"));
        assert!(clears("1.7.0", "1.8.0", "2"));
    }

    /// The possible list's own exclusion (U4c): texts with words too.
    #[test]
    fn past_everything_a_text_with_words_writes() {
        let off = |range: &str, patched: &str, version: &str| {
            Ceiling::loose(range, Some(patched)).and_then(|c| c.decides(&v(version)))
        };
        // the real run's lines (2026-12-05)
        for (range, patched, installed) in [
            ("28.0.13, 29.0.10, 30.0.3", ">= 28.0.0, >= 29.0.0, >= 30.0.0", "35.0.3"),
            (">= 28.0.0, >= 29.0.0, >= 30.0.0", "28.0.10, 29.0.7, 30.0.0", "35.0.3"),
            (
                "<= 2.7.5, and current main e2de8c7c536cac5a673a3aa60cc998815b62d247 after PR #28706",
                "v3.0.0",
                "3.4.2",
            ),
            ("<= v2.7.5 (current release)", "v3.0.0", "3.4.2"),
            ("<=latest", "v3.0.0", "3.4.2"),
            (
                "7.2.10 and below, 8.0.5 and below, 8.1.3 and below",
                "7.2.11 and above, 8.0.6 and above, 8.1.4 and above",
                "9",
            ),
            ("<= 9.+,  <= 8.+", "9.1.8, 8.5.14", "13.3.2"),
            (">= 2.49.0", "3.5.3 and 3.11.3", "3.16.0"),
            ("< 3.5.3 ; >= 3.6.0 and <3.11.3", "3.5.3 and 3.11.3", "3.16.0"),
            ("0.16.7 to 0.16.9", "0.17.0", "1.13.2"),
            ("all versions", "1.1.0", "3.5.0"),
            ("＜0.44.3", "0.45.0", "3.5.0"),
            ("Grafana Enterprise 8.1.0-beta1 - 8.4.5", "8.4.6", "13.3.2"),
        ] {
            assert_eq!(off(range, patched, installed), Some(true), "{range:?}");
        }
        // at the highest fix, but not past every version written
        assert_eq!(
            off("<= 9.+,  <= 8.+", "9.1.8, 8.5.14", "9.1.8"),
            Some(false)
        );
        assert_eq!(off("<= 2.7.5 (current)", "v3.0.0", "2.9.0"), Some(false));
        assert_eq!(
            off("7.2.10 and below", "7.2.11 and above", "7.2.10"),
            Some(false)
        );
        // the fix with prerelease text still counts as its release
        assert_eq!(off("<= 9.2.0-rc2", "9.2.0", "9.2.1"), Some(true));
        // no fix, or none with dots (commits): no exclusion
        assert_eq!(off("> main@4ffa26c9", "> main@4eb1003", "9.9.9"), None);
        assert_eq!(off("<9.x, <8.x", "", "13.3.2"), None);
        assert_eq!(off("= 1.8.0", "None", "1.13.2"), None);
        assert_eq!(off("< 10", "10", "11.0.0"), None);
        // a number standing alone counts, one inside a word does not
        assert_eq!(off("before 13", "12.0.1", "12.5.0"), Some(false));
        assert_eq!(off("up to 12.0.0 (#4021)", "12.0.1", "12.0.1"), Some(true));
        assert_eq!(
            off("since v9, fixed by 4ffa26c9", "10.0.0", "10.0.0"),
            Some(true)
        );
        assert_eq!(off("2.0.0-rc.7 and older", "2.0.0", "2.0.1"), Some(true));
        // a short tag: undecided where a missing number matters
        assert_eq!(off("<= 9.1.1", "9.1.2", "9"), None);
        assert_eq!(off("<= 8.1.1", "8.1.2", "9"), Some(true));
        assert_eq!(off("<= 12.3.9", "12.4.0", "12.4"), Some(true));
        // too many numbers: none
        assert_eq!(off("<= 1.2.3.4.5", "1.2.3.4.6", "9"), None);
    }

    #[test]
    fn versions_compare_by_their_numbers() {
        assert_eq!(v("12.0").cmp_written(&v("12.0.0")), Ordering::Equal);
        assert_eq!(v("v1.10").cmp_written(&v("1.9.9")), Ordering::Greater);
        assert_eq!(v("12.4").cmp_installed(&v("12.4.2")), None);
        assert_eq!(v("12.4").cmp_installed(&v("12.5.0")), Some(Ordering::Less));
        assert_eq!(
            v("20.0.14.4").cmp_installed(&v("20.0.14")),
            Some(Ordering::Greater)
        );
        assert!(AppVersion::parse("1.2.3-rc1").is_none());
        assert!(AppVersion::parse("1..2").is_none());
        assert!(AppVersion::parse("").is_none());
    }
}
