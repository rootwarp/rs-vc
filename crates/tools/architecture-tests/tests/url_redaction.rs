//! #669: each redactor of a logged URL gives the same text for the same input.
//!
//! `rvc-telemetry` is a leaf crate, so it cannot use `RedactedUrl` and has its
//! own copy. `rvc::config::log_url` calls `RedactedUrl`, and the tests of that
//! crate cover it.

use observability::logging::RedactedUrl;
use telemetry::config::redact_endpoint;

const INVALID: &str = "<invalid endpoint>";

/// `(input, text that must not appear, expected output)`.
const CASES: &[(&str, &[&str], &str)] = &[
    ("http://bn.example:5052", &[], "http://bn.example:5052/"),
    ("HTTP://BN.example/", &[], "http://bn.example/"),
    ("https://bn.example:443/", &[], "https://bn.example/"),
    (
        "https://:s3cret@bn.example/KEY?apikey=k",
        &["s3cret", "KEY", "apikey"],
        "https://bn.example/",
    ),
    ("https://s3user@bn.example", &["s3user"], "https://bn.example/"),
    (
        "https://s3user:s3pass@bn.example:8443/s3path?t=s3query#s3frag",
        &["s3user", "s3pass", "s3path", "s3query", "s3frag"],
        "https://bn.example:8443/",
    ),
    ("http://s3user:s3pass@[2001:db8::1]:4318/s3path", &["s3"], "http://[2001:db8::1]:4318/"),
    ("grpc://signer:9000", &[], "grpc://signer:9000/"),
    ("https://s3user:s3%40pass@bn.example/", &["s3"], "https://bn.example/"),
    // No host, or not a URL.
    ("", &[], INVALID),
    ("not a url", &["not a url"], INVALID),
    ("localhost:4318", &["4318"], INVALID),
    ("s3user:s3pass@bn.example", &["s3"], INVALID),
    ("file:///s3path", &["s3path"], INVALID),
    ("http://s3user:s3pass@[::1", &["s3"], INVALID),
    ("http://s3user:s3/pass@bn.example", &["s3"], INVALID),
    ("http://s3user:s3pass@bn.example:99999/", &["s3"], INVALID),
    // The parser reads the user name as the host.
    ("https://s3user:12/34@bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12?34@bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12#34@bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user\\x:s3pass@bn.example", &["s3"], INVALID),
    ("grpc://s3token%40signer:9000", &["s3token"], INVALID),
    ("https://s3user:12/34%40bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12?34%40bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12#34%40bn.example", &["s3user", "12", "34"], INVALID),
    // The `@` in other encodings. A `%` or a non-ASCII character after the host
    // is always refused.
    ("https://s3user:12/34%2540bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12?34%2540bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12#34%2540bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12\\34%2540bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12/34%2540bn.example/..", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12/34%2F%2540bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12/34\u{ff20}bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12/34\u{fe6b}bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12/34%EF%BC%A0bn.example", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12/34%ef%bc%a0bn.example", &["s3user", "12", "34"], INVALID),
    ("grpc://s3user:12/34%2540signer", &["s3user", "12", "34"], INVALID),
    ("grpc://s3user:12?34%2540signer", &["s3user", "12", "34"], INVALID),
    ("grpc://s3user:12#34%2540signer", &["s3user", "12", "34"], INVALID),
    ("grpc://s3user:12/34\u{ff20}signer", &["s3user", "12", "34"], INVALID),
    ("https://s3user/s3pass%2540bn.example", &["s3"], INVALID),
    ("http://bn.example/a%20b", &["a%20b"], INVALID),
    ("http://bn.example/a b", &["a b"], INVALID),
    ("http://bn.example/s3\u{e9}", &["s3"], INVALID),
    // A scheme that no program uses can be a secret.
    ("SECRET://x", &["SECRET"], INVALID),
    ("s3secret://bn.example/path", &["s3secret"], INVALID),
    ("s3secret://s3host/", &["s3"], INVALID),
    ("file://s3secret/etc/passwd", &["s3secret"], INVALID),
    ("unix://s3secret/sock", &["s3secret"], INVALID),
    ("ftp://bn.example/", &[], INVALID),
    // The same, but the parser removes the path segment with the `@`.
    ("https://s3user:12/34@bn.example/..", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12/34@bn.example/%2e%2e", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12/34@bn.example/./..", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12/34@bn.example\\..", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12/34@bn.example/.\t.", &["s3user", "12", "34"], INVALID),
    ("https://s3user:12\n/34@bn.example/..", &["s3user", "12", "34"], INVALID),
    ("https:/s3user:12/34@bn.example/..", &["s3user", "12", "34"], INVALID),
    ("https:///s3user:12/34@bn.example/..", &["s3user", "12", "34"], INVALID),
    ("https:s3user:12/34@bn.example/..", &["s3user", "12", "34"], INVALID),
    ("https:s3user:12/34@bn.example/..?://x", &["s3user", "12", "34"], INVALID),
    ("grpc://s3user:12/34@signer/..", &["s3user", "12", "34"], INVALID),
    // The parser reads the first path segment as the host.
    ("https:/s3path", &["s3path"], INVALID),
    ("https:///s3path", &["s3path"], INVALID),
    ("https://\\s3path", &["s3path"], INVALID),
    ("https://\n/s3path", &["s3path"], INVALID),
    // The parser removes the space around a URL.
    (" http://s3user:s3pass@bn.example:5052/..\n", &["s3"], "http://bn.example:5052/"),
];

#[test]
fn each_redactor_gives_the_text_of_the_case_table() {
    let mut wrong = Vec::new();
    for &(input, secrets, expected) in CASES {
        for secret in secrets {
            assert!(input.contains(secret), "{input:?} must contain {secret:?}");
            assert!(!expected.contains(secret), "{expected:?} must not contain {secret:?}");
        }
        let redactors = [
            ("RedactedUrl", RedactedUrl(input).to_string()),
            ("telemetry::config::redact_endpoint", redact_endpoint(input)),
        ];
        for (name, shown) in redactors {
            if shown != expected {
                wrong.push(format!("{name}: {input:?} gave {shown:?}, not {expected:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
