//! Metric and log labels for beacon node endpoints.

use observability::logging::RedactedUrl;

/// `scheme://host:port` with userinfo, path and query stripped — dashboards key on
/// host, not credentials or request path (issue 8.3 label hygiene).
///
/// Nodes behind one host have their own label when their URLs have a name:
/// `http://proxy:5052/bn-a#geth` gives `http://proxy:5052#geth`. No part or hash of
/// the path is in the label, because a path can hold a token. The label ignores a
/// name that [`has_valid_node_name`] rejects.
///
/// The host is `unknown` if [`RedactedUrl`] does not show it, because it can be the
/// user name of a URL with an unescaped password.
///
/// ```
/// let label = beacon::endpoint_label("http://proxy:5052/s3cret#geth");
/// assert_eq!(label, "http://proxy:5052#geth");
/// ```
pub fn endpoint_label(endpoint: &str) -> String {
    let shown = RedactedUrl(endpoint).to_string();
    let host = match shown.split_once("://") {
        Some(("http" | "https", _)) => shown.trim_end_matches('/'),
        _ => "unknown",
    };
    match endpoint.split_once('#') {
        Some((_, name)) if is_node_name(name) => format!("{host}#{name}"),
        _ => host.to_string(),
    }
}

/// False if `endpoint` has a `#name` that is not 1 to 32 characters of `A-Z`, `a-z`,
/// `0-9`, `-` and `_`.
pub fn has_valid_node_name(endpoint: &str) -> bool {
    endpoint.split_once('#').is_none_or(|(_, name)| is_node_name(name))
}

fn is_node_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `endpoint` without the node name of [`endpoint_label`] and without a final `/`.
pub fn request_base(endpoint: &str) -> &str {
    endpoint.split('#').next().unwrap_or_default().trim_end_matches('/')
}

#[cfg(test)]
mod tests {
    use super::{endpoint_label, has_valid_node_name};

    #[test]
    fn only_a_short_plain_name_is_a_part_of_the_label() {
        let host = "http://proxy:5052";
        let longest = "a".repeat(32);
        for name in ["geth", "Node_1-b", longest.as_str()] {
            let endpoint = format!("{host}/bn-a#{name}");
            assert_eq!(endpoint_label(&endpoint), format!("{host}#{name}"));
            assert!(has_valid_node_name(&endpoint), "{name}");
        }
        let too_long = "a".repeat(33);
        let unclear = ["a b", "a%20b", "é"];
        let names = ["", "token=s3cret", "a,b", "geth/", too_long.as_str()];
        for name in names.into_iter().chain(unclear) {
            let endpoint = format!("{host}/bn-a#{name}");
            let expected = if unclear.contains(&name) { "unknown" } else { host };
            assert_eq!(endpoint_label(&endpoint), expected);
            assert!(!has_valid_node_name(&endpoint), "{name}");
        }
        assert!(has_valid_node_name(host));
    }

    /// The parser reads the user name of these URLs as the host.
    #[test]
    fn a_user_name_is_not_a_part_of_the_label() {
        for endpoint in [
            "http://s3user:12/34@bn",
            "http://s3user:12#34@bn",
            "http://s3user:12/34@bn/..",
            "http://s3user:12/34%40bn",
        ] {
            assert_eq!(endpoint_label(endpoint), "unknown", "{endpoint}");
        }
        assert_eq!(endpoint_label("http://proxy:5052/node@1#geth"), "unknown#geth");
        assert_eq!(
            endpoint_label("http://s3user:s3pass@bn:5052/s3path#geth"),
            "http://bn:5052#geth"
        );
    }
}
