//! Load the vendored beacon-APIs `01e99a6` YAML, resolve `$ref`, and validate JSON.

#![allow(dead_code)]

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// The beacon-APIs commit this suite pins.
pub const BEACON_APIS_COMMIT: &str = "01e99a6530b22941f619bde525cbf8bb61991d42";

/// The 20 GET routes of the v1 subset.
pub const SUBSET_ROUTES: &[&str] = &[
    "/eth/v1/node/health",
    "/eth/v1/node/syncing",
    "/eth/v1/node/version",
    "/eth/v1/node/identity",
    "/eth/v1/node/peers",
    "/eth/v1/node/peers/{peer_id}",
    "/eth/v1/node/peer_count",
    "/eth/v1/config/spec",
    "/eth/v1/config/fork_schedule",
    "/eth/v1/config/deposit_contract",
    "/eth/v1/beacon/genesis",
    "/eth/v1/beacon/headers",
    "/eth/v1/beacon/headers/{block_id}",
    "/eth/v2/beacon/blocks/{block_id}",
    "/eth/v1/beacon/blocks/{block_id}/root",
    "/eth/v1/beacon/states/{state_id}/root",
    "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
    "/eth/v1/beacon/states/{state_id}/fork",
    "/eth/v1/beacon/states/{state_id}/validators",
    "/eth/v1/beacon/states/{state_id}/validators/{validator_id}",
];

/// SSE topics this server streams.
pub const SSE_TOPICS: &[&str] = &[
    "head",
    "head_v2",
    "block",
    "finalized_checkpoint",
    "chain_reorg",
];

pub fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("the workspace root")
}

pub fn spec_dir() -> PathBuf {
    workspace_root().join("testing/beacon-apis/01e99a6")
}

pub fn yaml_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(path) = stack.pop() {
        for entry in fs::read_dir(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())) {
            let entry = entry.expect("a directory entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("yaml") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

pub fn tree_sha256(dir: &Path) -> String {
    let mut hasher = Sha256::new();
    for path in yaml_files(dir) {
        let rel = path.strip_prefix(dir).expect("a path under the spec dir");
        hasher.update(rel.to_string_lossy().as_bytes());
        hasher.update([0]);
        hasher.update(fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())));
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// One loaded OpenAPI document.
pub struct Spec {
    dir: PathBuf,
    files: BTreeMap<PathBuf, Value>,
    root: Value,
}

impl Spec {
    pub fn load() -> Self {
        let dir = spec_dir();
        let mut files = BTreeMap::new();
        for path in yaml_files(&dir) {
            let text =
                fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let yaml: serde_yaml::Value =
                serde_yaml::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let json = serde_json::to_value(yaml).expect("YAML converts to JSON");
            let key = path.canonicalize().unwrap_or(path);
            files.insert(key, json);
        }
        let root_path = dir
            .join("beacon-node-oapi.yaml")
            .canonicalize()
            .expect("beacon-node-oapi.yaml");
        let root = files
            .get(&root_path)
            .cloned()
            .expect("beacon-node-oapi.yaml");
        Self { dir, files, root }
    }

    pub fn path_item(&self, path: &str) -> Value {
        let root_path = self
            .dir
            .join("beacon-node-oapi.yaml")
            .canonicalize()
            .expect("beacon-node-oapi.yaml");
        let item = self
            .root
            .pointer(&format!("/paths/{}", escape_pointer(path)))
            .unwrap_or_else(|| panic!("{path} is not in the OpenAPI paths"));
        let (file, _) = if let Some(reference) = item.get("$ref").and_then(Value::as_str) {
            split_ref(reference, &root_path, &self.dir)
        } else {
            (root_path.clone(), String::new())
        };
        let (resolved, owner) = self.resolve(item, &root_path);
        let base = if item.get("$ref").is_some() {
            owner
        } else {
            file
        };
        self.inline(&resolved, &base, &mut Vec::new())
    }

    pub fn operation<'a>(&self, item: &'a Value, method: &str) -> &'a Value {
        item.get(method)
            .unwrap_or_else(|| panic!("{method} is not on the path item"))
    }

    /// Documented status codes of `GET path`.
    pub fn get_statuses(&self, path: &str) -> BTreeSet<u16> {
        let item = self.path_item(path);
        let responses = self.operation(&item, "get")["responses"]
            .as_object()
            .expect("responses");
        responses.keys().filter_map(|k| k.parse().ok()).collect()
    }

    pub fn declares_ssz(&self, path: &str, status: u16) -> bool {
        self.content(path, status, "application/octet-stream")
            .is_some()
    }

    pub fn content(&self, path: &str, status: u16, media: &str) -> Option<Value> {
        let item = self.path_item(path);
        let response = self.response_of(&item, status)?;
        response.get("content").and_then(|c| c.get(media)).cloned()
    }

    fn response_of(&self, item: &Value, status: u16) -> Option<Value> {
        let responses = self.operation(item, "get").get("responses")?;
        let raw = responses.get(status.to_string())?;
        Some(self.resolve(raw, &self.dir.join("beacon-node-oapi.yaml")).0)
    }

    /// The beacon-APIs `ErrorMessage` schema, with every `$ref` inlined.
    pub fn error_schema(&self) -> Value {
        let raw = self
            .root
            .pointer("/components/schemas/ErrorMessage")
            .expect("ErrorMessage");
        let mut bundled = self.inline(
            raw,
            &self.dir.join("beacon-node-oapi.yaml"),
            &mut Vec::new(),
        );
        if let Some(obj) = bundled.as_object_mut() {
            obj.entry("$schema".to_owned())
                .or_insert_with(|| json!("https://json-schema.org/draft/2020-12/schema"));
        }
        bundled
    }

    /// JSON schema of `GET path` `status` `media`, with every `$ref` inlined.
    pub fn json_schema(&self, path: &str, status: u16, media: &str) -> Option<Value> {
        let content = self.content(path, status, media)?;
        let schema = content.get("schema")?;
        let mut bundled = self.inline(
            schema,
            &self.dir.join("beacon-node-oapi.yaml"),
            &mut Vec::new(),
        );
        if let Some(obj) = bundled.as_object_mut() {
            obj.entry("$schema".to_owned())
                .or_insert_with(|| json!("https://json-schema.org/draft/2020-12/schema"));
        }
        Some(bundled)
    }

    pub fn validate(&self, schema: &Value, instance: &Value) -> Vec<String> {
        let schema = rewrite_unbounded_patterns(schema);
        let validator = jsonschema::validator_for(&schema)
            .unwrap_or_else(|e| panic!("the schema compiles: {e}"));
        validator
            .iter_errors(instance)
            .map(|e| e.to_string())
            .collect()
    }

    /// Follow `$ref` until the node has no `$ref`. The path is the file that owns that node.
    fn resolve(&self, value: &Value, base: &Path) -> (Value, PathBuf) {
        let Some(reference) = value.get("$ref").and_then(Value::as_str) else {
            return (value.clone(), base.to_path_buf());
        };
        let (file, pointer) = split_ref(reference, base, &self.dir);
        let doc = self
            .files
            .get(&file)
            .unwrap_or_else(|| panic!("{} is not vendored", file.display()));
        let target = if pointer.is_empty() {
            doc
        } else {
            doc.pointer(&pointer)
                .unwrap_or_else(|| panic!("{reference} is missing"))
        };
        let (mut resolved, owner) = self.resolve(target, &file);
        if let (Some(dst), Some(src)) = (resolved.as_object_mut(), value.as_object()) {
            for (k, v) in src {
                if k != "$ref" {
                    dst.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
        (resolved, owner)
    }

    fn inline(&self, value: &Value, base: &Path, stack: &mut Vec<String>) -> Value {
        match value {
            Value::Object(map) => {
                if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
                    if stack.iter().any(|s| s == reference) {
                        return json!({});
                    }
                    stack.push(reference.to_owned());
                    let (resolved, owner) = self.resolve(value, base);
                    let out = self.inline(&resolved, &owner, stack);
                    stack.pop();
                    return out;
                }
                let mut out = Map::new();
                for (k, v) in map {
                    out.insert(k.clone(), self.inline(v, base, stack));
                }
                Value::Object(out)
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| self.inline(v, base, stack)).collect())
            }
            other => other.clone(),
        }
    }
}

fn escape_pointer(path: &str) -> String {
    path.replace('~', "~0").replace('/', "~1")
}

/// `jsonschema` rejects `{0,2147483648}`: the rust `regex` crate cannot compile that bound.
/// The OpenAPI `Transaction` pattern uses it. `{0,}` accepts the same hex strings.
fn rewrite_unbounded_patterns(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if k == "pattern" {
                    if let Some(pattern) = v.as_str() {
                        out.insert(
                            k.clone(),
                            Value::String(pattern.replace("{0,2147483648}", "{0,}")),
                        );
                        continue;
                    }
                }
                out.insert(k.clone(), rewrite_unbounded_patterns(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(rewrite_unbounded_patterns).collect()),
        other => other.clone(),
    }
}

fn split_ref(reference: &str, base: &Path, spec_dir: &Path) -> (PathBuf, String) {
    let (file_part, pointer) = match reference.split_once('#') {
        Some((file, pointer)) => (file, pointer.to_owned()),
        None => (reference, String::new()),
    };
    let file = if file_part.is_empty() {
        base.canonicalize().unwrap_or_else(|_| base.to_path_buf())
    } else {
        let joined = base.parent().unwrap_or(spec_dir).join(file_part);
        joined.canonicalize().unwrap_or_else(|_| normalize(&joined))
    };
    (file, pointer)
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out.canonicalize().unwrap_or(out)
}

/// Shared Gloas containers: YAML type name and `consensus-types` struct name.
pub const SHARED_GLOAS: &[(&str, &str, &str)] = &[
    ("attestation.yaml", "Attestation", "Attestation"),
    (
        "attestation.yaml",
        "IndexedAttestation",
        "IndexedAttestation",
    ),
    (
        "attester_slashing.yaml",
        "AttesterSlashing",
        "AttesterSlashing",
    ),
    ("block.yaml", "BeaconBlockBody", "BeaconBlockBody"),
    ("block.yaml", "SignedBeaconBlock", "SignedBeaconBlock"),
    ("builder.yaml", "Builder", "Builder"),
    (
        "builder.yaml",
        "BuilderPendingWithdrawal",
        "BuilderPendingWithdrawal",
    ),
    (
        "builder.yaml",
        "BuilderPendingPayment",
        "BuilderPendingPayment",
    ),
    (
        "execution_payload.yaml",
        "ExecutionPayload",
        "ExecutionPayload",
    ),
    (
        "execution_payload_bid.yaml",
        "ExecutionPayloadBid",
        "ExecutionPayloadBid",
    ),
    (
        "execution_payload_bid.yaml",
        "SignedExecutionPayloadBid",
        "SignedExecutionPayloadBid",
    ),
    (
        "execution_payload_envelope.yaml",
        "ExecutionPayloadEnvelope",
        "ExecutionPayloadEnvelope",
    ),
    (
        "execution_payload_envelope.yaml",
        "SignedExecutionPayloadEnvelope",
        "SignedExecutionPayloadEnvelope",
    ),
    (
        "execution_requests.yaml",
        "BuilderDepositRequest",
        "BuilderDepositRequest",
    ),
    (
        "execution_requests.yaml",
        "BuilderExitRequest",
        "BuilderExitRequest",
    ),
    (
        "execution_requests.yaml",
        "ExecutionRequests",
        "ExecutionRequests",
    ),
    (
        "payload_attestation.yaml",
        "PayloadAttestationData",
        "PayloadAttestationData",
    ),
    (
        "payload_attestation.yaml",
        "PayloadAttestation",
        "PayloadAttestation",
    ),
    (
        "payload_attestation.yaml",
        "PayloadAttestationMessage",
        "PayloadAttestationMessage",
    ),
    ("state.yaml", "BeaconState", "BeaconState"),
    (
        "validator.yaml",
        "SignedAggregateAndProof",
        "SignedAggregateAndProof",
    ),
    (
        "proposer_preferences.yaml",
        "ProposerPreferences",
        "ProposerPreferences",
    ),
    (
        "proposer_preferences.yaml",
        "SignedProposerPreferences",
        "SignedProposerPreferences",
    ),
    (
        "data_column_sidecar.yaml",
        "DataColumnSidecar",
        "DataColumnSidecar",
    ),
];

pub fn yaml_fields(file: &str, type_name: &str) -> Vec<String> {
    let path = spec_dir().join("types/gloas").join(file);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let yaml: serde_yaml::Value = serde_yaml::from_str(&text).expect("Gloas YAML");
    let schema = yaml
        .get("Gloas")
        .and_then(|g| g.get(type_name))
        .unwrap_or_else(|| panic!("{file} has no Gloas.{type_name}"));
    if let Some(props) = schema
        .get("properties")
        .and_then(serde_yaml::Value::as_mapping)
    {
        return props
            .keys()
            .filter_map(|k| k.as_str().map(str::to_owned))
            .collect();
    }
    panic!("{file} Gloas.{type_name} has no properties");
}

pub fn rust_fields(struct_name: &str) -> Vec<String> {
    let src =
        fs::read_to_string(workspace_root().join("crates/common/consensus-types/src/gloas/mod.rs"))
            .expect("consensus-types gloas module");
    rust_fields_in(&src, struct_name)
}

/// Field names of `struct_name` in `src`, in declaration order.
///
/// A field type may continue on the next line. The parser joins those lines
/// and splits fields only at a comma whose `<>`, `()`, and `{}` depth is 0.
pub fn rust_fields_in(src: &str, struct_name: &str) -> Vec<String> {
    let body = struct_body(src, struct_name);
    parse_struct_fields(body)
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn struct_body<'a>(src: &'a str, name: &str) -> &'a str {
    let bytes = src.as_bytes();
    let mut from = 0;
    while let Some(rel) = src[from..].find(name) {
        let at = from + rel;
        let before_ok = at == 0 || !is_ident_byte(bytes[at - 1]);
        let after = at + name.len();
        let after_ok = after >= bytes.len() || !is_ident_byte(bytes[after]);
        if before_ok && after_ok {
            let mut i = after;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'<' {
                i = skip_balanced(src, i, b'<', b'>');
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
            }
            if i < bytes.len() && bytes[i] == b'{' {
                let end = skip_balanced(src, i, b'{', b'}');
                return &src[i + 1..end - 1];
            }
        }
        from = at + name.len();
    }
    panic!("{name} is not in consensus-types gloas");
}

fn skip_balanced(src: &str, start: usize, open: u8, close: u8) -> usize {
    let bytes = src.as_bytes();
    let mut depth = 0i32;
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    panic!("unbalanced {open}{close} in consensus-types gloas");
}

fn parse_struct_fields(body: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut angle = 0i32;
    let mut brace = 0i32;
    let mut paren = 0i32;
    let mut start = 0;
    for (idx, ch) in body.char_indices() {
        match ch {
            '<' => angle += 1,
            '>' => angle -= 1,
            '{' => brace += 1,
            '}' => brace -= 1,
            '(' => paren += 1,
            ')' => paren -= 1,
            ',' if angle == 0 && brace == 0 && paren == 0 => {
                push_field_name(&body[start..idx], &mut fields);
                start = idx + 1;
            }
            _ => {}
        }
    }
    push_field_name(&body[start..], &mut fields);
    fields
}

fn push_field_name(part: &str, fields: &mut Vec<String>) {
    let trimmed = part.trim();
    if trimmed.is_empty() {
        return;
    }
    let Some((name, _)) = trimmed.split_once(':') else {
        return;
    };
    let name = name
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with('/'))
        .unwrap_or("")
        .trim();
    if !name.is_empty() && name.bytes().all(is_ident_byte) {
        fields.push(name.to_owned());
    }
}

/// Allowlist entries from `testing/beacon-apis/allowlist.toml`.
pub fn allowlist() -> Vec<(String, String)> {
    let path = workspace_root().join("testing/beacon-apis/allowlist.toml");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let value: toml::Value = toml::from_str(&text).expect("allowlist.toml");
    value
        .get("allow")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .map(|entry| {
            let id = entry
                .get("id")
                .and_then(toml::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let reason = entry
                .get("reason")
                .and_then(toml::Value::as_str)
                .unwrap_or("")
                .to_owned();
            (id, reason)
        })
        .collect()
}
