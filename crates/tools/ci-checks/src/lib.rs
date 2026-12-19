//! CI hardening gate for GitHub Actions workflows.
//!
//! Each workflow is parsed as YAML (so quoting, flow mappings, escapes and aliases cannot
//! hide anything), and the raw text is scanned only where the YAML tree loses information:
//! version comments, and `${{` expressions inside YAML comments. Rules:
//!
//! 1. No `pull_request_target` trigger.
//! 2. Every `uses:` value, anywhere in the tree, is a local `./` action, a `docker://` image
//!    pinned by `@sha256:<64 hex>`, or `owner/repo[/path]@<40 hex>`. Each pinned value must
//!    appear verbatim on its own `uses` line, followed by a `# <version>` comment. A `uses`
//!    line is a block entry (`[- ]uses: <value>`, key optionally quoted) or a flow mapping whose
//!    first key is `uses` (`[- ]{ uses: <value> }`), and the parser must place a `uses` key's
//!    value on it; any other line holding the text, block-scalar content included, is ignored.
//! 3. The top-level `permissions` is exactly `contents: read`, and job-level `permissions`
//!    grant nothing above `read` (each scope `read` or `none`, or `read-all`). A reviewed
//!    entry of [`JOB_PERMISSIONS`] may grant one higher access on one job of one file.
//! 4. A workflow triggered by `pull_request` references no secrets: no `secrets` identifier,
//!    in any letter case, after a `${{` (to the end of the raw line, comment lines included,
//!    and to the end of each decoded string in the parsed job that holds it), no `secrets`
//!    identifier anywhere in a job- or step-level `if:` (GitHub evaluates it as an expression
//!    even without `${{`), and no `secrets:` key with a non-empty value. A reviewed entry of
//!    [`JOB_SECRETS`] allows `secrets.NAME` only on that job of that file. An allowed secret
//!    in one job does not cover a decoded secret, an escape, or an alias in another job. A
//!    bare `secrets` word and a `secrets:` key stay forbidden.
//! 5. No workflow sets `FUZZ_LOCK_CARGO`, which replaces cargo in `scripts/check-fuzz-lock.sh`'s
//!    resolution check and is for that script's tests only. Coarse: no mapping key or string
//!    anywhere in the tree contains the name, in any letter case (an `env:` key at any level, a
//!    `run:` script that exports it or writes it to `$GITHUB_ENV`). YAML comments may name it.
//! 6. The `runner` context appears only under a key where GitHub provides it: the step keys, job
//!    `outputs`, `environment.url`, and the `env` of a container or a service. GitHub rejects
//!    the complete workflow file for any other use, for example in a job-level `env`.
//!
//! YAML merge keys (`<<`) are rejected because GitHub does not apply them.

use std::fmt;
use std::path::Path;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::Marker;
use yaml_rust2::{Yaml, YamlLoader};

pub mod fuzz_keys;
pub mod kurtosis;
pub mod locked;
pub mod release_inputs;

/// One broken rule, reported as `ERROR <file>[:<line>]: <message>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub file: String,
    pub line: Option<usize>,
    pub message: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "ERROR {}:{line}: {}", self.file, self.message),
            None => write!(f, "ERROR {}: {}", self.file, self.message),
        }
    }
}

/// Result of checking a directory: how many workflow files were read, and what is wrong.
#[derive(Debug)]
pub struct Report {
    pub files: usize,
    pub violations: Vec<Violation>,
}

/// One reviewed job permission above `read`.
///
/// `file` is the workflow file name (`ci.yml`), not a path. `scripts/tests/test_workflow_hardening.py`
/// reads this list and compares it with the live workflows.
#[derive(Debug, Clone, Copy)]
pub struct JobPermission {
    pub file: &'static str,
    pub job: &'static str,
    pub scope: &'static str,
    pub access: &'static str,
    pub reason: &'static str,
}

/// Reviewed write permissions. Each entry is one scope of one job of one workflow.
pub const JOB_PERMISSIONS: &[JobPermission] = &[
    JobPermission {
        file: "ci.yml",
        job: "coverage",
        scope: "pull-requests",
        access: "write",
        reason: "The coverage job posts a sticky comment on the pull request.",
    },
    JobPermission {
        file: "docker.yml",
        job: "scan",
        scope: "security-events",
        access: "write",
        reason: "The scan job uploads a Trivy SARIF report and does not run on pull_request.",
    },
    JobPermission {
        file: "docker.yml",
        job: "push",
        scope: "packages",
        access: "write",
        reason: "The push job publishes images to GHCR and runs only on a v tag.",
    },
    JobPermission {
        file: "claude.yml",
        job: "claude",
        scope: "id-token",
        access: "write",
        reason: "The claude job requests an OIDC token for the Claude Code action.",
    },
];

/// One reviewed `secrets.NAME` in a workflow that `pull_request` triggers.
#[derive(Debug, Clone, Copy)]
pub struct JobSecret {
    pub file: &'static str,
    pub job: &'static str,
    pub name: &'static str,
    pub reason: &'static str,
}

/// Reviewed `secrets.NAME` uses. A bare `secrets` word and a `secrets:` key stay forbidden.
pub const JOB_SECRETS: &[JobSecret] = &[JobSecret {
    file: "docker.yml",
    job: "push",
    name: "GITHUB_TOKEN",
    reason: "The push job logs in to GHCR with the job token.",
}];

fn job_permission_allowed(file: &str, job: &str, scope: &str, access: &str) -> bool {
    JOB_PERMISSIONS.iter().any(|entry| {
        entry.file == file && entry.job == job && entry.scope == scope && entry.access == access
    })
}

fn job_secret_allowed(file: &str, job: &str, name: &str) -> bool {
    JOB_SECRETS.iter().any(|entry| {
        entry.file == file && entry.job == job && entry.name.eq_ignore_ascii_case(name)
    })
}

/// The job whose block contains 1-based `line_no`. A job key is indented by exactly two spaces.
fn job_at_line(text: &str, line_no: usize) -> Option<String> {
    let mut in_jobs = false;
    let mut job = None;
    for (i, line) in text.lines().enumerate() {
        if i + 1 > line_no {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !in_jobs {
            if trimmed == "jobs:" || trimmed.starts_with("jobs:") {
                in_jobs = true;
            }
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_jobs = false;
            continue;
        }
        let Some(rest) = line.strip_prefix("  ") else {
            continue;
        };
        if rest.starts_with([' ', '\t', '-', '#']) {
            continue;
        }
        let name = rest
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(['"', '\'']);
        if !name.is_empty() && !name.contains(' ') && rest.contains(':') {
            job = Some(name.to_owned());
        }
    }
    job
}

/// Names in `secrets.NAME` after the first `${{`.
/// `Err` when a `secrets` word is not that form.
fn secret_dot_names(s: &str) -> Result<Vec<String>, ()> {
    let Some(open) = s.find("${{") else {
        return Ok(Vec::new());
    };
    let tail = &s[open + 3..];
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let mut names = Vec::new();
    let mut search_from = 0;
    let lower = tail.to_ascii_lowercase();
    while let Some(rel) = lower[search_from..].find("secrets") {
        let at = search_from + rel;
        let before = tail[..at].chars().next_back();
        let word = !before.is_some_and(ident);
        let after = &tail[at + "secrets".len()..];
        if word {
            let trimmed = after.trim_start_matches([' ', '\t']);
            let Some(after_dot) = trimmed.strip_prefix('.') else {
                return Err(());
            };
            let after_dot = after_dot.trim_start_matches([' ', '\t']);
            let name: String = after_dot.chars().take_while(|&c| ident(c)).collect();
            if name.is_empty() {
                return Err(());
            }
            let name_len = name.len();
            names.push(name);
            let skipped = after.len() - trimmed.len();
            let dot_and_space = trimmed.len() - after_dot.len();
            search_from = at + "secrets".len() + skipped + dot_and_space + name_len;
        } else {
            search_from = at + "secrets".len();
        }
    }
    Ok(names)
}

fn line_secrets_allowed(file: &str, text: &str, line_no: usize, line: &str) -> bool {
    let Ok(names) = secret_dot_names(line) else {
        return false;
    };
    if names.is_empty() {
        return false;
    }
    let Some(job) = job_at_line(text, line_no) else {
        return false;
    };
    names
        .iter()
        .all(|name| job_secret_allowed(file, &job, name))
}

/// A decoded string is allowed only when every `secrets.NAME` in it is reviewed for this
/// parsed job. A string outside a job has no such job. The loader copies an alias into the
/// job that uses it, so the string is judged there and not at the anchor.
fn decoded_string_allowed(file: &str, job: Option<&str>, s: &str) -> bool {
    if !secrets_after_expression_open(s) {
        return true;
    }
    let Some(job) = job else {
        return false;
    };
    match secret_dot_names(s) {
        Ok(names) if !names.is_empty() => {
            names.iter().all(|name| job_secret_allowed(file, job, name))
        }
        _ => false,
    }
}

fn note_decoded_secrets(file: &str, job: Option<&str>, node: &Yaml, bad: &mut Vec<String>) {
    each_string(node, &mut |s| {
        if decoded_string_allowed(file, job, s) {
            return;
        }
        let site = match job {
            Some(job) => format!("job {job}"),
            None => "outside a job".to_owned(),
        };
        bad.push(site);
    });
}

/// Decoded `secrets` references, one site per offending string. Job bodies are judged as
/// that job. Everything else is outside a job.
fn decoded_secret_sites(file: &str, doc: &Yaml) -> Vec<String> {
    let mut bad = Vec::new();
    let Yaml::Hash(top) = doc else {
        return bad;
    };
    for (k, val) in top {
        if k.as_str() == Some("jobs") {
            if let Yaml::Hash(jobs) = val {
                for (job, body) in jobs {
                    note_decoded_secrets(file, None, job, &mut bad);
                    let job_name = job.as_str().unwrap_or("");
                    note_decoded_secrets(file, Some(job_name), body, &mut bad);
                }
            } else {
                note_decoded_secrets(file, None, val, &mut bad);
            }
            continue;
        }
        note_decoded_secrets(file, None, k, &mut bad);
        note_decoded_secrets(file, None, val, &mut bad);
    }
    bad
}

/// Checks every `*.yml` / `*.yaml` file directly in `dir`. An unreadable directory or one
/// without workflow files is an error, never a pass.
pub fn check_dir(dir: &Path) -> Result<Report, String> {
    check_yaml_dir(dir, "workflow files", check_workflow)
}

/// Runs `check(file name, text)` on every `*.yml` / `*.yaml` file directly in `dir`, sorted.
/// An unreadable directory or file, or no such file at all (`no <what> in <dir>`), is an
/// error, so an empty or mistyped directory never passes.
pub(crate) fn check_yaml_dir(
    dir: &Path,
    what: &str,
    check: fn(&str, &str) -> Vec<Violation>,
) -> Result<Report, String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let is_yaml = matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("yml" | "yaml")
        );
        if is_yaml && path.is_file() {
            paths.push(path);
        }
    }
    if paths.is_empty() {
        return Err(format!("no {what} in {}", dir.display()));
    }
    paths.sort();
    let mut violations = Vec::new();
    for path in &paths {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        violations.extend(check(&name, &text));
    }
    Ok(Report {
        files: paths.len(),
        violations,
    })
}

/// Checks one workflow file's text. `name` is only used to label violations.
pub fn check_workflow(name: &str, text: &str) -> Vec<Violation> {
    let mut v = Checker {
        name,
        text,
        out: Vec::new(),
    };
    let docs = match YamlLoader::load_from_str(text) {
        Ok(docs) => docs,
        Err(e) => {
            v.error(None, format!("not valid YAML: {e}"));
            return v.out;
        }
    };
    let [doc] = docs.as_slice() else {
        v.error(None, "expected exactly one YAML document".into());
        return v.out;
    };
    if !matches!(doc, Yaml::Hash(_)) {
        v.error(None, "workflow is not a mapping".into());
        return v.out;
    }
    v.merge_keys(doc);
    let events = v.triggers(doc);
    v.uses(doc);
    v.permissions(doc);
    v.fuzz_lock_cargo(doc);
    v.runner_context(doc);
    if events.iter().any(|e| e == "pull_request") {
        v.secrets(doc);
    }
    v.out
}

/// The variable rule 5 keeps out of every workflow.
const FUZZ_LOCK_CARGO: &str = "FUZZ_LOCK_CARGO";

fn names_fuzz_lock_cargo(s: &str) -> bool {
    s.to_ascii_uppercase().contains(FUZZ_LOCK_CARGO)
}

/// The keys where GitHub provides the `runner` context, and everything below them. `*` is any
/// one key. Source: "Context availability" in the GitHub Actions contexts reference.
const RUNNER_KEYS: &[&[&str]] = &[
    &["jobs", "*", "container", "env"],
    &["jobs", "*", "environment", "url"],
    &["jobs", "*", "outputs"],
    &["jobs", "*", "services", "*", "env"],
    &["jobs", "*", "steps", "continue-on-error"],
    &["jobs", "*", "steps", "env"],
    &["jobs", "*", "steps", "if"],
    &["jobs", "*", "steps", "name"],
    &["jobs", "*", "steps", "run"],
    &["jobs", "*", "steps", "timeout-minutes"],
    &["jobs", "*", "steps", "with"],
    &["jobs", "*", "steps", "working-directory"],
];

fn path_starts_with(path: &[String], pattern: &[&str]) -> bool {
    path.len() >= pattern.len() && pattern.iter().zip(path).all(|(p, k)| *p == "*" || p == k)
}

/// Reads one expression up to its `}}` or the end of `s`. Returns whether it uses the `runner`
/// context, in any letter case, and the text after the expression. A string literal and a
/// property (`matrix.runner`) are not the context.
fn scan_expression(s: &str) -> (bool, &str) {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let mut uses_runner = false;
    let mut after_dot = false;
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        if let Some(after) = rest.strip_prefix("}}") {
            return (uses_runner, after);
        }
        if ident(c) {
            let end = rest.find(|c| !ident(c)).unwrap_or(rest.len());
            uses_runner |= !after_dot && rest[..end].eq_ignore_ascii_case("runner");
            after_dot = false;
            rest = &rest[end..];
            continue;
        }
        rest = &rest[c.len_utf8()..];
        if c == '\'' {
            rest = rest.split_once('\'').map_or("", |(_, after)| after);
        }
        if !c.is_whitespace() {
            after_dot = c == '.';
        }
    }
    (uses_runner, rest)
}

/// True if any `${{ }}` in `s` uses the `runner` context.
fn template_uses_runner(s: &str) -> bool {
    let mut rest = s;
    while let Some((_, expression)) = rest.split_once("${{") {
        let (uses_runner, after) = scan_expression(expression);
        if uses_runner {
            return true;
        }
        rest = after;
    }
    false
}

/// Collects the key path of each string that uses the `runner` context where GitHub does not
/// provide it. A sequence adds nothing to the path.
fn runner_misuses(node: &Yaml, path: &mut Vec<String>, found: &mut Vec<String>) {
    match node {
        Yaml::String(s) => {
            // A job-level `if:` is an expression even without `${{`.
            let bare_if = path.len() == 3 && path_starts_with(path, &["jobs", "*", "if"]);
            let uses_runner = template_uses_runner(s) || (bare_if && scan_expression(s).0);
            if uses_runner && !RUNNER_KEYS.iter().any(|keys| path_starts_with(path, keys)) {
                found.push(path.join("."));
            }
        }
        Yaml::Hash(h) => {
            for (k, val) in h {
                runner_misuses(k, path, found);
                path.push(render(k));
                runner_misuses(val, path, found);
                path.pop();
            }
        }
        Yaml::Array(items) => {
            for item in items {
                runner_misuses(item, path, found);
            }
        }
        _ => {}
    }
}

struct Checker<'a> {
    name: &'a str,
    text: &'a str,
    out: Vec<Violation>,
}

fn key<'y>(map: &'y Yaml, k: &str) -> Option<&'y Yaml> {
    match map {
        Yaml::Hash(h) => h.get(&Yaml::String(k.to_owned())),
        _ => None,
    }
}

/// Calls `f(key, value)` for every mapping entry in the tree.
fn each_entry<'y>(node: &'y Yaml, f: &mut dyn FnMut(&'y Yaml, &'y Yaml)) {
    match node {
        Yaml::Hash(h) => {
            for (k, val) in h {
                f(k, val);
                each_entry(k, f);
                each_entry(val, f);
            }
        }
        Yaml::Array(items) => items.iter().for_each(|i| each_entry(i, f)),
        _ => {}
    }
}

/// Calls `f` for every string scalar in the tree, keys included.
fn each_string<'y>(node: &'y Yaml, f: &mut dyn FnMut(&'y str)) {
    match node {
        Yaml::String(s) => f(s),
        Yaml::Hash(h) => {
            for (k, val) in h {
                each_string(k, f);
                each_string(val, f);
            }
        }
        Yaml::Array(items) => items.iter().for_each(|i| each_string(i, f)),
        _ => {}
    }
}

fn render(node: &Yaml) -> String {
    match node {
        Yaml::String(s) => s.clone(),
        Yaml::Null => "null".into(),
        Yaml::Hash(h) => {
            let parts: Vec<String> = h
                .iter()
                .map(|(k, val)| format!("{}: {}", render(k), render(val)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        other => format!("{other:?}"),
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `owner/repo[/path]@<40 hex>`.
fn is_sha_pinned(r: &str) -> bool {
    let Some((path, sha)) = r.rsplit_once('@') else {
        return false;
    };
    let mut parts = path.split('/');
    let owner_repo_ok = matches!((parts.next(), parts.next()), (Some(o), Some(r)) if !o.is_empty() && !r.is_empty());
    let chars_ok = path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'));
    owner_repo_ok && chars_ok && is_hex(sha, 40)
}

/// `docker://<image>@sha256:<64 hex>`.
fn is_digest_pinned(r: &str) -> bool {
    let Some(image) = r.strip_prefix("docker://") else {
        return false;
    };
    match image.rsplit_once("@sha256:") {
        Some((name, digest)) => {
            !name.is_empty() && !name.contains(char::is_whitespace) && is_hex(digest, 64)
        }
        None => false,
    }
}

/// True if a `secrets` identifier, in any letter case (GitHub matches context names
/// case-insensitively), appears anywhere in `s`: the word itself, not part of a longer
/// identifier such as `my_secrets` or `secrets-dir`.
fn mentions_secrets(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    s.match_indices("secrets").any(|(i, m)| {
        let before = s[..i].chars().next_back();
        let after = s[i + m.len()..].chars().next();
        !before.is_some_and(ident) && !after.is_some_and(ident)
    })
}

/// True if a `secrets` identifier appears anywhere in `s` after its first `${{`. Deliberately
/// coarse: it does not look for the closing `}}` (which may sit inside a quoted string), so
/// anything after an expression opens counts, and a false positive is preferred to a miss.
fn secrets_after_expression_open(s: &str) -> bool {
    s.find("${{")
        .is_some_and(|open| mentions_secrets(&s[open + 3..]))
}

/// Strips `["']?uses["']?\s*:\s*["']?` (the same quote on both sides of the key) from `s`.
fn strip_uses_key(s: &str) -> Option<&str> {
    let quote = s.chars().next().filter(|c| matches!(c, '"' | '\''));
    let s = match quote {
        Some(q) => s[1..].strip_prefix("uses")?.strip_prefix(q)?,
        None => s.strip_prefix("uses")?,
    };
    let s = s.trim_start_matches([' ', '\t']).strip_prefix(':')?;
    let s = s.trim_start_matches([' ', '\t']);
    Some(s.strip_prefix(['"', '\'']).unwrap_or(s))
}

/// True if `line` is a `uses` entry for `value`: `^\s*(-\s+)?["']?uses["']?\s*:\s*["']?<value>`,
/// or the same inside a flow mapping whose first key is `uses` (`- { uses: <value> }`). A
/// `run:`, `name:` or comment line that merely contains the text does not count.
fn is_uses_line_for(line: &str, value: &str) -> bool {
    let mut rest = line.trim_start_matches([' ', '\t']);
    if let Some(after_dash) = rest.strip_prefix('-') {
        if !after_dash.starts_with([' ', '\t']) {
            return false;
        }
        rest = after_dash.trim_start_matches([' ', '\t']);
    }
    if let Some(flow) = rest.strip_prefix('{') {
        rest = flow.trim_start_matches([' ', '\t']);
    }
    strip_uses_key(rest).is_some_and(|v| v.starts_with(value))
}

/// Where a node sits in its parent collection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Key,
    Value,
    Item,
}

/// A collection the parser is inside: a mapping (expecting a key next, or a value) or a
/// sequence.
enum Open {
    Map { expect_key: bool },
    Seq,
}

/// Records the line of every scalar value of a `uses` key, from the parser's event markers,
/// so a raw line only counts as a `uses` line where the YAML tree has one (never inside a block
/// scalar or any other string).
#[derive(Default)]
struct UsesValues {
    open: Vec<Open>,
    /// The last key seen was `uses`, and its value has not been read yet.
    after_uses_key: bool,
    /// `(1-based line, value)` of every scalar `uses` value.
    found: Vec<(usize, String)>,
}

impl UsesValues {
    /// The role of the next node in its parent, which then expects what follows it.
    fn next_role(&mut self) -> Role {
        match self.open.last_mut() {
            Some(Open::Map { expect_key }) => {
                let role = if *expect_key { Role::Key } else { Role::Value };
                *expect_key = !*expect_key;
                role
            }
            Some(Open::Seq) | None => Role::Item,
        }
    }

    /// A node other than a `uses` key: the pending `uses` value, if any, is consumed by it.
    fn node(&mut self, scalar: Option<&str>, mark: Marker) {
        let role = self.next_role();
        let after_uses_key = std::mem::take(&mut self.after_uses_key);
        match (role, scalar) {
            (Role::Key, Some("uses")) => self.after_uses_key = true,
            (Role::Value, Some(v)) if after_uses_key => {
                self.found.push((mark.line(), v.to_owned()));
            }
            _ => {}
        }
    }

    /// The `uses` values of `text` (none if it does not parse).
    fn of(text: &str) -> Vec<(usize, String)> {
        let mut values = Self::default();
        match Parser::new_from_str(text).load(&mut values, true) {
            Ok(()) => values.found,
            Err(_) => Vec::new(),
        }
    }
}

impl MarkedEventReceiver for UsesValues {
    fn on_event(&mut self, ev: Event, mark: Marker) {
        match ev {
            Event::Scalar(v, ..) => self.node(Some(&v), mark),
            Event::Alias(_) => self.node(None, mark),
            Event::MappingStart(..) => {
                self.node(None, mark);
                self.open.push(Open::Map { expect_key: true });
            }
            Event::SequenceStart(..) => {
                self.node(None, mark);
                self.open.push(Open::Seq);
            }
            Event::MappingEnd | Event::SequenceEnd => {
                self.open.pop();
            }
            _ => {}
        }
    }
}

impl<'a> Checker<'a> {
    fn error(&mut self, line: Option<usize>, message: String) {
        self.out.push(Violation {
            file: self.name.to_owned(),
            line,
            message,
        });
    }

    /// 1-based numbers of the raw lines that contain `needle`.
    fn lines_containing(&self, needle: &str) -> Vec<(usize, &'a str)> {
        let text: &'a str = self.text;
        text.lines()
            .enumerate()
            .filter(|(_, l)| l.contains(needle))
            .map(|(i, l)| (i + 1, l))
            .collect()
    }

    fn merge_keys(&mut self, doc: &Yaml) {
        let mut found = false;
        each_entry(doc, &mut |k, _| found |= k.as_str() == Some("<<"));
        if found {
            self.error(
                None,
                "YAML merge keys (<<) are not allowed; GitHub does not apply them".into(),
            );
        }
    }

    /// Rule 5: one violation per raw line naming `FUZZ_LOCK_CARGO` outside a comment, or one
    /// without a line when only a decoded string (an escape) names it.
    fn fuzz_lock_cargo(&mut self, doc: &Yaml) {
        let mut found = false;
        each_string(doc, &mut |s| found |= names_fuzz_lock_cargo(s));
        if !found {
            return;
        }
        let message = format!(
            "{FUZZ_LOCK_CARGO} is set: it replaces cargo in scripts/check-fuzz-lock.sh's \
             resolution check and is for that script's tests only (any key or string naming it \
             counts)"
        );
        let text: &'a str = self.text;
        let lines: Vec<usize> = text
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim_start().starts_with('#') && names_fuzz_lock_cargo(l))
            .map(|(i, _)| i + 1)
            .collect();
        if lines.is_empty() {
            self.error(None, message);
            return;
        }
        for line in lines {
            self.error(Some(line), message.clone());
        }
    }

    /// Rule 6.
    fn runner_context(&mut self, doc: &Yaml) {
        let mut found = Vec::new();
        runner_misuses(doc, &mut Vec::new(), &mut found);
        for site in found {
            self.error(
                None,
                format!(
                    "{site}: the `runner` context is not available here, and GitHub rejects the \
                     complete workflow file; set the value in a step"
                ),
            );
        }
    }

    /// Returns the trigger event names; flags pull_request_target and malformed `on`.
    fn triggers(&mut self, doc: &Yaml) -> Vec<String> {
        let mut events = Vec::new();
        let mut malformed = false;
        match key(doc, "on") {
            Some(Yaml::String(e)) => events.push(e.clone()),
            Some(Yaml::Array(items)) => {
                for item in items {
                    match item {
                        Yaml::String(e) => events.push(e.clone()),
                        _ => malformed = true,
                    }
                }
            }
            Some(Yaml::Hash(h)) => {
                for k in h.keys() {
                    match k {
                        Yaml::String(e) => events.push(e.clone()),
                        _ => malformed = true,
                    }
                }
            }
            _ => malformed = true,
        }
        if malformed {
            self.error(None, "`on:` must name its trigger events".into());
        }
        if events.iter().any(|e| e == "pull_request_target") {
            self.error(None, "pull_request_target is forbidden".into());
        }
        events
    }

    fn uses(&mut self, doc: &Yaml) {
        let mut values = Vec::new();
        each_entry(doc, &mut |k, val| {
            if k.as_str() == Some("uses") {
                values.push(val);
            }
        });
        let marked = UsesValues::of(self.text);
        let mut seen: Vec<&str> = Vec::new();
        for val in values.iter().copied() {
            let Some(r) = val.as_str() else {
                self.error(None, format!("uses: {} is not a string", render(val)));
                continue;
            };
            if r.starts_with("./") || seen.contains(&r) {
                continue;
            }
            seen.push(r);
            let lines = self.lines_containing(r);
            if !is_sha_pinned(r) && !is_digest_pinned(r) {
                let line = lines.first().map(|(n, _)| *n);
                self.error(
                    line,
                    format!("uses: {r} is not pinned to a full commit SHA (or image digest)"),
                );
                continue;
            }
            // Each occurrence needs its own plain `uses: <value>` line, so the version comment
            // cannot be borrowed from a comment, a block scalar or another line holding the
            // same text: the line must hold a `uses` value as parsed.
            let uses_lines: Vec<_> = lines
                .into_iter()
                .filter(|(n, raw)| {
                    is_uses_line_for(raw, r) && marked.iter().any(|(m, v)| m == n && v == r)
                })
                .collect();
            let occurrences = values.iter().filter(|v| v.as_str() == Some(r)).count();
            if uses_lines.len() < occurrences {
                self.error(
                    None,
                    format!(
                        "uses: {r} must be written verbatim on its own uses line so its version comment can be checked"
                    ),
                );
            }
            for (n, raw) in uses_lines {
                let after = &raw[raw.find(r).map_or(0, |i| i + r.len())..];
                let after = after.trim_start_matches(['"', '\'', ' ', '\t', '}', ',']);
                let has_version = after
                    .strip_prefix('#')
                    .is_some_and(|c| !c.trim().is_empty());
                if !has_version {
                    self.error(
                        Some(n),
                        format!("uses: {r} has no '# <version>' version comment"),
                    );
                }
            }
        }
    }

    fn permissions(&mut self, doc: &Yaml) {
        match key(doc, "permissions") {
            Some(p @ Yaml::Hash(h))
                if h.len() == 1 && key(p, "contents").and_then(Yaml::as_str) == Some("read") => {}
            Some(other) => self.error(
                None,
                format!(
                    "top-level permissions must be exactly 'contents: read' (found: {})",
                    render(other)
                ),
            ),
            None => self.error(
                None,
                "top-level permissions must be exactly 'contents: read' (found: none)".into(),
            ),
        }
        let Some(Yaml::Hash(jobs)) = key(doc, "jobs") else {
            self.error(None, "workflow has no jobs mapping".into());
            return;
        };
        for (job, body) in jobs {
            let Some(perms) = key(body, "permissions") else {
                continue;
            };
            let job_name = job.as_str().unwrap_or("");
            let file = self.name;
            let read_only = match perms {
                Yaml::String(s) => s == "read-all",
                Yaml::Hash(h) => h.iter().all(|(k, val)| {
                    let Some(scope) = k.as_str() else {
                        return false;
                    };
                    let Some(access) = val.as_str() else {
                        return false;
                    };
                    access == "read"
                        || access == "none"
                        || job_permission_allowed(file, job_name, scope, access)
                }),
                _ => false,
            };
            if !read_only {
                self.error(
                    None,
                    format!(
                        "job {}: permissions may only be read or none (found: {})",
                        render(job),
                        render(perms)
                    ),
                );
            }
        }
    }

    fn secrets(&mut self, doc: &Yaml) {
        // Raw text, comment lines included: from a `${{` to the end of its line.
        let mut raw = Vec::new();
        for (i, line) in self.text.lines().enumerate() {
            if !secrets_after_expression_open(line) {
                continue;
            }
            let line_no = i + 1;
            if line_secrets_allowed(self.name, self.text, line_no, line) {
                continue;
            }
            raw.push(line_no);
        }
        for line in &raw {
            self.error(
                Some(*line),
                "secrets are forbidden in a pull_request workflow \
                 (any `secrets` word after `${{` on the line counts)"
                    .into(),
            );
        }
        self.secrets_in_conditions(doc);
        // Decoded scalars, per parsed job. An allowed expression elsewhere in the file
        // does not skip this walk.
        for site in decoded_secret_sites(self.name, doc) {
            self.error(
                None,
                format!(
                    "secrets are forbidden in a pull_request workflow (in a decoded string of {site})"
                ),
            );
        }
        let mut passed = Vec::new();
        each_entry(doc, &mut |k, val| {
            let empty = match val {
                Yaml::Null => true,
                Yaml::String(s) => s.is_empty(),
                Yaml::Hash(h) => h.is_empty(),
                Yaml::Array(a) => a.is_empty(),
                _ => false,
            };
            let is_secrets_key = k
                .as_str()
                .is_some_and(|k| k.eq_ignore_ascii_case("secrets"));
            if is_secrets_key && !empty {
                passed.push(render(val));
            }
        });
        for val in passed {
            self.error(
                None,
                format!("secrets: {val} is forbidden in a pull_request workflow"),
            );
        }
    }

    /// Job- and step-level `if:` values are expressions even without `${{`, so any `secrets`
    /// identifier in one counts.
    fn secrets_in_conditions(&mut self, doc: &Yaml) {
        let Some(Yaml::Hash(jobs)) = key(doc, "jobs") else {
            return;
        };
        let mut found = Vec::new();
        for (job, body) in jobs {
            let job = render(job);
            if let Some(cond) = key(body, "if").and_then(Yaml::as_str) {
                if mentions_secrets(cond) {
                    found.push(format!("job {job}: if: {cond}"));
                }
            }
            let Some(Yaml::Array(steps)) = key(body, "steps") else {
                continue;
            };
            for (i, step) in steps.iter().enumerate() {
                if let Some(cond) = key(step, "if").and_then(Yaml::as_str) {
                    if mentions_secrets(cond) {
                        found.push(format!("job {job} step {}: if: {cond}", i + 1));
                    }
                }
            }
        }
        for what in found {
            self.error(
                None,
                format!("{what} references secrets; forbidden in a pull_request workflow"),
            );
        }
    }
}

#[cfg(test)]
mod tests;
