//! The beacon-APIs `01e99a6` schemas these types follow.
//!
//! The response-schema fixture is the part 1 routes, the node network routes, and beacon genesis,
//! headers, the block root, block v2 and the five state reads. The checker walks the JSON
//! Schema keywords those schemas use. A keyword, type, or pattern it does not
//! know fails the caller, so the fixture cannot gain a rule that is silently
//! skipped.

use serde_json::Value;

const FIXTURE: &str = include_str!("../tests/fixtures/beacon-apis-01e99a6.json");

/// The beacon-APIs commit the fixtures were copied from.
pub const BEACON_APIS_COMMIT: &str = "01e99a6530b22941f619bde525cbf8bb61991d42";

/// Topics and example `data` of the events `cl-api` streams, at [`BEACON_APIS_COMMIT`].
pub const EVENTSTREAM_FIXTURE: &str =
    include_str!("../tests/fixtures/beacon-apis-01e99a6-eventstream.json");

/// The fixture: `paths` and the `components` their `$ref`s point at.
pub struct Spec {
    /// The parsed fixture, including `source.commit`.
    pub root: Value,
}

impl Spec {
    /// The pinned response-schema fixture.
    #[must_use]
    pub fn load() -> Self {
        Self { root: serde_json::from_str(FIXTURE).expect("the fixture is JSON") }
    }

    /// `value`, with any chain of `$ref` (`#/a/b`) followed.
    #[must_use]
    pub fn resolve<'a>(&'a self, mut value: &'a Value) -> &'a Value {
        while let Some(target) = value.get("$ref").and_then(Value::as_str) {
            let pointer = target
                .strip_prefix('#')
                .unwrap_or_else(|| panic!("{target}: only local references"));
            value = self
                .root
                .pointer(pointer)
                .unwrap_or_else(|| panic!("{target}: not in the fixture"));
        }
        value
    }

    /// The documented response of `GET path` with `status`.
    #[must_use]
    pub fn response(&self, path: &str, status: u16) -> Option<&Value> {
        let operation = self.root["paths"].get(path)?.get("get")?;
        operation["responses"].get(status.to_string()).map(|r| self.resolve(r))
    }

    /// The JSON schema of a response, `None` for a response without content.
    #[must_use]
    pub fn json_schema<'a>(&'a self, response: &'a Value) -> Option<&'a Value> {
        response.get("content").map(|c| &c["application/json"]["schema"])
    }

    /// A component schema by name.
    #[must_use]
    pub fn schema(&self, name: &str) -> &Value {
        &self.root["components"]["schemas"][name]
    }

    /// Every way `value` breaks `schema`.
    #[must_use]
    pub fn errors(&self, schema: &Value, value: &Value) -> Vec<String> {
        let mut errors = Vec::new();
        self.check(schema, value, "$", &mut errors);
        errors
    }

    fn check(&self, schema: &Value, value: &Value, at: &str, errors: &mut Vec<String>) {
        let schema = self.resolve(schema);
        let rules = schema
            .as_object()
            .unwrap_or_else(|| panic!("{at}: a schema is an object, not {schema}"));
        let mut failures = Vec::new();
        let mut fail = |what: String| failures.push(format!("{at}: {what}, got {value}"));
        for (keyword, rule) in rules {
            match keyword.as_str() {
                "title" => {}
                "type" => {
                    let ok = match rule.as_str() {
                        Some("object") => value.is_object(),
                        Some("array") => value.is_array(),
                        Some("string") => value.is_string(),
                        Some("boolean") => value.is_boolean(),
                        Some("number") => value.is_number(),
                        Some("integer") => value.is_i64() || value.is_u64(),
                        Some("null") => value.is_null(),
                        _ => panic!("{at}: unknown type {rule}"),
                    };
                    if !ok {
                        fail(format!("expected type {rule}"));
                    }
                }
                "enum" => {
                    if !rule.as_array().unwrap().contains(value) {
                        fail(format!("expected one of {rule}"));
                    }
                }
                "oneOf" => {
                    let fits = |sub: &&Value| self.errors(sub, value).is_empty();
                    let matched = rule.as_array().unwrap().iter().filter(fits).count();
                    if matched != 1 {
                        fail(format!("{matched} of oneOf match"));
                    }
                }
                "format" => {
                    assert_eq!(rule, "hex", "{at}: unknown format");
                    let hex = value.as_str().and_then(|s| s.strip_prefix("0x"));
                    if value.is_string()
                        && !hex.is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                    {
                        fail("expected 0x-prefixed hex".into());
                    }
                }
                "pattern" => {
                    // The patterns the fixture has: `^0x[a-fA-F0-9]{N}$`, and `{N,}` for N or more.
                    let pattern = rule.as_str().unwrap();
                    let count = pattern
                        .strip_prefix("^0x[a-fA-F0-9]{")
                        .and_then(|rest| rest.strip_suffix("}$"));
                    let least = count.and_then(|n| n.strip_suffix(','));
                    let digits: usize = least
                        .or(count)
                        .and_then(|n| n.parse().ok())
                        .unwrap_or_else(|| panic!("{at}: unsupported pattern {pattern}"));
                    if let Some(s) = value.as_str() {
                        let hex = s.strip_prefix("0x").unwrap_or("");
                        if !s.starts_with("0x")
                            || hex.len() < digits
                            || (least.is_none() && hex.len() != digits)
                            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
                        {
                            fail(format!("expected {pattern}"));
                        }
                    }
                }
                "minimum" | "maximum" => {
                    let bound = rule.as_f64().unwrap();
                    if let Some(n) = value.as_f64() {
                        let ok = if keyword == "minimum" { n >= bound } else { n <= bound };
                        if !ok {
                            fail(format!("{keyword} {bound}"));
                        }
                    }
                }
                "required" => {
                    if let Some(object) = value.as_object() {
                        for name in rule.as_array().unwrap() {
                            if !object.contains_key(name.as_str().unwrap()) {
                                fail(format!("missing required {name}"));
                            }
                        }
                    }
                }
                "properties" => {
                    if let Some(object) = value.as_object() {
                        for (name, sub) in rule.as_object().unwrap() {
                            if let Some(v) = object.get(name) {
                                self.check(sub, v, &format!("{at}.{name}"), errors);
                            }
                        }
                    }
                }
                "items" => {
                    if let Some(items) = value.as_array() {
                        for (i, v) in items.iter().enumerate() {
                            self.check(rule, v, &format!("{at}[{i}]"), errors);
                        }
                    }
                }
                other => panic!("{at}: the checker does not know the keyword {other:?}"),
            }
        }
        errors.extend(failures);
    }

    /// The checker catches what it should, so a pass means something.
    pub fn self_check(&self) {
        use serde_json::json;
        let fork = json!({"$ref": "#/components/schemas/Fork"});
        let good = json!({"previous_version": "0x00000001", "current_version": "0x0000000A", "epoch": "1"});
        assert_eq!(self.errors(&fork, &good), Vec::<String>::new());
        for bad in [
            json!({"previous_version": "0x00000001", "current_version": "0x00000002"}),
            json!({"previous_version": "0x00000001", "current_version": "0x00000002", "epoch": 1}),
            json!({"previous_version": "0x0001", "current_version": "0x00000002", "epoch": "1"}),
            json!({"previous_version": "0x0000000g", "current_version": "0x00000002", "epoch": "1"}),
            json!({"previous_version": "000000001", "current_version": "0x00000002", "epoch": "1"}),
            json!([good]),
        ] {
            assert!(!self.errors(&fork, &bad).is_empty(), "{bad}");
        }
        let peer = self.schema("Peer");
        let good = json!({"peer_id": "16U", "enr": null, "last_seen_p2p_address": "/ip4",
                          "state": "connected", "direction": "inbound"});
        for (key, value, fits) in [
            ("enr", json!("enr:a"), true),
            ("enr", json!(1), false),
            ("state", json!("connecting"), true),
            ("state", json!("Connected"), false),
            ("direction", json!("up"), false),
        ] {
            let mut peer_json = good.clone();
            peer_json[key] = value;
            assert_eq!(self.errors(peer, &peer_json).is_empty(), fits, "{peer_json}");
        }
        let bits = self.schema("Bitvector");
        for (value, fits) in [("0x0f", true), ("0x0f0f", true), ("0x", false), ("0f0f", false)] {
            assert_eq!(self.errors(bits, &json!(value)).is_empty(), fits, "{value}");
        }
        let syncing =
            self.json_schema(self.response("/eth/v1/node/syncing", 200).unwrap()).unwrap();
        let data = json!({"head_slot": "1", "sync_distance": "0", "is_syncing": false,
                          "is_optimistic": false, "el_offline": false});
        assert!(self.errors(syncing, &json!({ "data": data })).is_empty());
        let mut wrong = data.clone();
        wrong["is_syncing"] = json!("false");
        assert!(!self.errors(syncing, &json!({ "data": wrong })).is_empty());
        assert!(!self.errors(syncing, &data).is_empty());
        let error = self.schema("ErrorMessage");
        assert!(self.errors(error, &json!({"code": 404, "message": "x"})).is_empty());
        assert!(!self.errors(error, &json!({"code": "404", "message": "x"})).is_empty());
    }
}
