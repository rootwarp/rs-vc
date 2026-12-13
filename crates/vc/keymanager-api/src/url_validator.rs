use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use observability::logging::RedactedUrl;
use thiserror::Error;
use tokio::sync::Semaphore;

/// Errors from remote-signer URL validation.
///
/// All variants are client-caused (bad input or policy refusal) and therefore
/// client-safe to surface via the central mapper
/// ([`crate::error::map_url_validation_error`]).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UrlValidationError {
    #[error("Invalid URL: {0}")]
    InvalidUrl(String),
    #[error("HTTP not allowed without --allow-insecure-remote-signer flag")]
    HttpNotAllowed,
    /// The text does not have the scheme, because it can be a user name or a secret.
    #[error("Unsupported URL scheme")]
    UnsupportedScheme,
    #[error("URL has no host")]
    NoHost,
    #[error("Private/reserved IP not allowed: {0}")]
    PrivateOrReservedIp(String),
    #[error("Private/reserved IPv6 not allowed: {0}")]
    PrivateOrReservedIpv6(String),
    #[error("DNS resolution failed for {host}: {reason}")]
    DnsResolutionFailed { host: String, reason: String },
    #[error("DNS resolution returned no addresses for {0}")]
    DnsNoAddresses(String),
    #[error("DNS resolution for {host} did not finish in {timeout:?}")]
    DnsTimedOut { host: String, timeout: Duration },
    #[error(
        "DNS-rebinding protection: hostname {host} resolves to a private/reserved IP \
         (ISSUE-4.9 / L-9): {detail}"
    )]
    DnsRebinding { host: String, detail: String },
}

impl UrlValidationError {
    /// URL validation failures are always client-caused and safe to surface.
    pub fn is_client_safe(&self) -> bool {
        true
    }
}

pub fn validate_remote_signer_url(
    url_str: &str,
    allow_insecure: bool,
) -> Result<url::Url, UrlValidationError> {
    let url =
        url::Url::parse(url_str).map_err(|e| UrlValidationError::InvalidUrl(e.to_string()))?;

    match url.scheme() {
        "https" => {}
        "http" if allow_insecure => {
            tracing::warn!(url = %RedactedUrl(url_str), "Remote signer URL uses plaintext HTTP");
        }
        "http" => {
            return Err(UrlValidationError::HttpNotAllowed);
        }
        _ => return Err(UrlValidationError::UnsupportedScheme),
    }

    match url.host() {
        Some(url::Host::Ipv4(v4)) => validate_ip(IpAddr::V4(v4))?,
        Some(url::Host::Ipv6(v6)) => validate_ip(IpAddr::V6(v6))?,
        Some(url::Host::Domain(_)) => {}
        None => return Err(UrlValidationError::NoHost),
    }

    Ok(url)
}

/// How many DNS lookups of remote signer URLs run at the same time.
pub const DNS_LOOKUP_CONCURRENCY: usize = 2;

/// How long a URL check waits for a free DNS lookup and its answer.
pub const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// A blocking resolver: `host` and `port` to IP addresses.
pub type Resolver = dyn Fn(&str, u16) -> std::io::Result<Vec<IpAddr>> + Send + Sync;

/// The limit of the DNS lookups of the remote signer URL check.
///
/// Each lookup runs on the blocking pool and owns a permit until the resolver
/// returns, also after the check timed out. Thus a resolver that does not
/// answer holds at most `permits` blocking threads. The timeout includes the
/// wait for a permit.
pub struct DnsLookupLimit {
    permits: Arc<Semaphore>,
    timeout: Duration,
    resolve: Arc<Resolver>,
}

impl DnsLookupLimit {
    /// A limit of `permits` lookups at a time, each check bounded by `timeout`.
    ///
    /// # Panics
    ///
    /// If `permits` is zero.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use std::time::Duration;
    ///
    /// use rvc_keymanager_api::url_validator::DnsLookupLimit;
    ///
    /// let public = std::net::IpAddr::from([8, 8, 8, 8]);
    /// let limit = DnsLookupLimit::new(1, Duration::from_secs(1), Arc::new(move |_, _| Ok(vec![public])));
    /// ```
    pub fn new(permits: usize, timeout: Duration, resolve: Arc<Resolver>) -> Self {
        assert!(permits >= 1, "the DNS lookup limit needs at least one permit");
        Self { permits: Arc::new(Semaphore::new(permits)), timeout, resolve }
    }

    async fn lookup(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, UrlValidationError> {
        let permits = Arc::clone(&self.permits);
        let resolve = Arc::clone(&self.resolve);
        let lookup_host = host.to_owned();
        let lookup = async move {
            let permit =
                permits.acquire_owned().await.expect("the DNS lookup semaphore is never closed");
            tokio::task::spawn_blocking(move || {
                let resolved = resolve(&lookup_host, port);
                drop(permit);
                resolved
            })
            .await
        };
        match tokio::time::timeout(self.timeout, lookup).await {
            Ok(Ok(resolved)) => resolved.map_err(|e| UrlValidationError::DnsResolutionFailed {
                host: host.to_owned(),
                reason: e.to_string(),
            }),
            // The join error can carry a panic payload, thus it is not used.
            Ok(Err(_)) => Err(UrlValidationError::DnsResolutionFailed {
                host: host.to_owned(),
                reason: "the lookup task did not finish".into(),
            }),
            Err(_) => Err(UrlValidationError::DnsTimedOut {
                host: host.to_owned(),
                timeout: self.timeout,
            }),
        }
    }
}

impl Default for DnsLookupLimit {
    /// [`DNS_LOOKUP_CONCURRENCY`] lookups through the system resolver, each
    /// check bounded by [`DNS_LOOKUP_TIMEOUT`].
    fn default() -> Self {
        Self::new(DNS_LOOKUP_CONCURRENCY, DNS_LOOKUP_TIMEOUT, Arc::new(system_resolve))
    }
}

impl std::fmt::Debug for DnsLookupLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsLookupLimit")
            .field("available", &self.permits.available_permits())
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// The system resolver (`getaddrinfo`), as `tokio::net::lookup_host` uses it.
fn system_resolve(host: &str, port: u16) -> std::io::Result<Vec<IpAddr>> {
    use std::net::ToSocketAddrs;
    Ok((host, port).to_socket_addrs()?.map(|addr| addr.ip()).collect())
}

/// Async runtime variant: parses+validates the URL string AND, when the host
/// is a domain name, resolves it under `dns` and validates every resolved IP
/// against the private/reserved deny-list.
///
/// ISSUE-4.9 / L-9: prevents DNS-rebinding attacks where a hostname resolves
/// to an allowed IP at startup but to a private IP at request time. Each
/// outbound `import_remote_keys` call re-resolves the hostname and refuses
/// if any current resolution maps to a denied range (`10/8`, `172.16/12`,
/// `192.168/16`, `169.254/16`, CGNAT, loopback, `::1`, `fc00::/7`,
/// `fe80::/10`, IPv4-mapped variants of any of the above).
pub async fn validate_remote_signer_url_runtime(
    url_str: &str,
    allow_insecure: bool,
    dns: &DnsLookupLimit,
) -> Result<url::Url, UrlValidationError> {
    let url = validate_remote_signer_url(url_str, allow_insecure)?;

    if let Some(url::Host::Domain(host)) = url.host() {
        // The resolver takes a port; default to 443 (HTTPS) when no port is
        // specified — the port doesn't affect IP validation.
        let host = host.to_string();
        let resolved = dns.lookup(&host, url.port().unwrap_or(443)).await?;

        if resolved.is_empty() {
            return Err(UrlValidationError::DnsNoAddresses(host));
        }

        validate_resolved_ips(&resolved)
            .map_err(|e| UrlValidationError::DnsRebinding { host, detail: e.to_string() })?;
    }

    Ok(url)
}

/// Validate every IP in `ips` against the private/reserved deny-list.
///
/// Returns the first violation; any single denied IP is enough to refuse
/// the connection (rebinding protection requires that NO resolution maps
/// to a denied range).
pub(crate) fn validate_resolved_ips(ips: &[IpAddr]) -> Result<(), UrlValidationError> {
    for ip in ips {
        validate_ip(*ip)?;
    }
    Ok(())
}

fn validate_ip(ip: IpAddr) -> Result<(), UrlValidationError> {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || is_cgnat(v4)
            {
                return Err(UrlValidationError::PrivateOrReservedIp(v4.to_string()));
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return Err(UrlValidationError::PrivateOrReservedIpv6(v6.to_string()));
            }
            // Link-local fe80::/10
            if v6.segments()[0] & 0xffc0 == 0xfe80 {
                return Err(UrlValidationError::PrivateOrReservedIpv6(v6.to_string()));
            }
            // Unique local fc00::/7
            if v6.segments()[0] & 0xfe00 == 0xfc00 {
                return Err(UrlValidationError::PrivateOrReservedIpv6(v6.to_string()));
            }
            // IPv4-mapped IPv6 (::ffff:x.x.x.x)
            if let Some(v4) = v6.to_ipv4_mapped() {
                validate_ip(IpAddr::V4(v4))?;
            }
        }
    }
    Ok(())
}

fn is_cgnat(v4: std::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 100 && (octets[1] & 0xC0) == 64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_dns_lookup_limit_is_two_lookups_and_five_seconds() {
        let limit = DnsLookupLimit::default();
        assert_eq!(limit.permits.available_permits(), 2);
        assert_eq!(limit.timeout, Duration::from_secs(5));
    }

    #[test]
    fn test_https_url_accepted() {
        let result = validate_remote_signer_url("https://signer.example.com:9000", false);
        assert!(result.is_ok());
    }

    #[test]
    fn test_http_url_rejected_without_flag() {
        let result = validate_remote_signer_url("http://signer.example.com:9000", false);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), UrlValidationError::HttpNotAllowed));
    }

    #[test]
    fn test_http_url_accepted_with_flag() {
        let result = validate_remote_signer_url("http://signer.example.com:9000", true);
        assert!(result.is_ok());
    }

    #[test]
    fn test_plaintext_http_warning_shows_only_the_host() {
        #[derive(Clone, Default)]
        struct Output(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Output {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("output lock").extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let output = Output::default();
        let writer = output.clone();
        let subscriber =
            tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();

        tracing::subscriber::with_default(subscriber, || {
            validate_remote_signer_url("http://s3user:s3pass@signer.example:9000/s3path", true)
                .expect("The flag must allow plaintext HTTP.");
        });

        let bytes = output.0.lock().expect("output lock").clone();
        let line = String::from_utf8(bytes).expect("The log must be UTF-8.");
        assert!(line.contains("url=http://signer.example:9000/\n"), "{line}");
        for secret in ["s3user", "s3pass", "s3path"] {
            assert!(!line.contains(secret), "{line}");
        }
    }

    #[test]
    fn test_file_scheme_rejected() {
        let result = validate_remote_signer_url("file:///etc/passwd", false);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), UrlValidationError::UnsupportedScheme));
    }

    /// The scheme can be a user name or a secret, so no error shows it.
    #[test]
    fn test_the_error_does_not_show_the_scheme() {
        for url in ["s3token:x@signer.example:9000", "s3token://signer.example"] {
            let err = validate_remote_signer_url(url, true).expect_err("no http scheme");
            assert!(!err.to_string().contains("s3token"), "{err}");
        }
    }

    #[test]
    fn test_ftp_scheme_rejected() {
        let result = validate_remote_signer_url("ftp://example.com", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_loopback_rejected() {
        let result = validate_remote_signer_url("https://127.0.0.1:9000", false);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("Private/reserved IP"));
        assert!(err.is_client_safe());
    }

    #[test]
    fn test_private_10_rejected() {
        let result = validate_remote_signer_url("https://10.0.0.1:9000", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_private_192_168_rejected() {
        let result = validate_remote_signer_url("https://192.168.1.1:9000", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_private_172_16_rejected() {
        let result = validate_remote_signer_url("https://172.16.0.1:9000", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_link_local_rejected() {
        let result = validate_remote_signer_url("https://169.254.1.1:9000", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_cgnat_rejected() {
        let result = validate_remote_signer_url("https://100.64.0.1:9000", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_ipv6_loopback_rejected() {
        let result = validate_remote_signer_url("https://[::1]:9000", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_ipv4_mapped_ipv6_loopback_rejected() {
        let result = validate_remote_signer_url("https://[::ffff:127.0.0.1]:9000", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_public_ip_accepted() {
        let result = validate_remote_signer_url("https://8.8.8.8:9000", false);
        assert!(result.is_ok());
    }

    #[test]
    fn test_hostname_accepted() {
        let result = validate_remote_signer_url("https://signer.example.com", false);
        assert!(result.is_ok());
    }

    #[test]
    fn test_invalid_url_rejected() {
        let result = validate_remote_signer_url("not-a-url", false);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), UrlValidationError::InvalidUrl(_)));
    }

    #[test]
    fn test_unspecified_ip_rejected() {
        let result = validate_remote_signer_url("https://0.0.0.0:9000", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_ipv6_unique_local_rejected() {
        let result = validate_remote_signer_url("https://[fd00::1]:9000", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_ipv6_link_local_rejected() {
        let result = validate_remote_signer_url("https://[fe80::1]:9000", false);
        assert!(result.is_err());
    }

    // ── ISSUE-4.9 / L-9: validate_resolved_ips + runtime hostname re-resolve ──

    #[test]
    fn test_resolved_ips_all_public_pass() {
        let ips = [IpAddr::from([8, 8, 8, 8]), IpAddr::from([1, 1, 1, 1])];
        assert!(validate_resolved_ips(&ips).is_ok());
    }

    #[test]
    fn test_resolved_ips_one_private_fails() {
        // The rebinding-protection contract: a single denied IP in the
        // resolution set must refuse the connection.
        let ips = [IpAddr::from([8, 8, 8, 8]), IpAddr::from([10, 0, 0, 1])];
        let err = validate_resolved_ips(&ips).expect_err("private IP must reject");
        assert!(err.to_string().contains("Private/reserved"));
    }

    #[test]
    fn test_resolved_ips_only_loopback_fails() {
        let ips = [IpAddr::from([127, 0, 0, 1])];
        let err = validate_resolved_ips(&ips).expect_err("loopback must reject");
        assert!(err.to_string().contains("Private/reserved"));
    }

    #[test]
    fn test_resolved_ips_ipv4_mapped_loopback_fails() {
        // ::ffff:127.0.0.1 — IPv4-mapped IPv6 loopback; must be caught by
        // the to_ipv4_mapped fallthrough in validate_ip.
        let v6: std::net::Ipv6Addr = "::ffff:127.0.0.1".parse().expect("valid ipv4-mapped ipv6");
        let ips = [IpAddr::V6(v6)];
        assert!(validate_resolved_ips(&ips).is_err());
    }

    /// Rebinding scenario: hostname resolves to public IP at startup but to
    /// private IP at request time.  The runtime path must refuse.
    ///
    /// We exercise this via a synthetic resolution set rather than a real
    /// DNS server (CI doesn't control DNS).  The runtime function uses
    /// `validate_resolved_ips` internally, so this assertion covers the
    /// contract: if any current-resolution IP is in the deny-list, the
    /// connection is refused.
    #[test]
    fn test_rebinding_simulated_resolution_to_private_rejected() {
        let ips = [IpAddr::from([192, 168, 1, 100])];
        assert!(validate_resolved_ips(&ips).is_err());
    }

    #[tokio::test]
    async fn test_runtime_loopback_literal_rejected() {
        // The literal-IP path must still apply (validate_remote_signer_url
        // is called first inside the runtime variant).
        let result = validate_remote_signer_url_runtime(
            "https://127.0.0.1:9000",
            false,
            &DnsLookupLimit::default(),
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_runtime_https_literal_public_ip_succeeds() {
        let result = validate_remote_signer_url_runtime(
            "https://8.8.8.8:9000",
            false,
            &DnsLookupLimit::default(),
        )
        .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_runtime_invalid_url_rejected() {
        let result =
            validate_remote_signer_url_runtime("not-a-url", false, &DnsLookupLimit::default())
                .await;
        assert!(result.is_err());
    }

    #[test]
    fn test_url_validation_error_is_client_safe() {
        assert!(UrlValidationError::HttpNotAllowed.is_client_safe());
        assert!(UrlValidationError::NoHost.is_client_safe());
        assert!(UrlValidationError::InvalidUrl("x".into()).is_client_safe());
    }
}
