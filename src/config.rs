//! Runtime configuration, shared defaults and input validation.
//!
//! Construct a [`Config`] using its default implementation and override
//! only the values required by the embedding application.
//!
//! Validation checks selected configuration invariants. It does not
//! guarantee that a listener can be bound or that external services
//! are reachable.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

/// Default listener address: IPv4 loopback.
pub const DEFAULT_HOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// Default listener port.
pub const DEFAULT_PORT: u16 = 1443;

/// Default configured buffer size, in KiB.
pub const DEFAULT_BUFFER_KB: usize = 256;

/// Default connection pool size setting.
pub const DEFAULT_POOL_SIZE: usize = 4;

/// Configuration for one Vereteno instance.
///
/// Use [`Config::default`] to obtain the standard settings.
/// Call [`Config::validate`] to check supported configuration
/// invariants before starting the service.
///
/// The custom [`std::fmt::Debug`] implementation redacts the secret.
/// Cloning this structure also clones any configured secret.
///
/// # Example
///
/// ```
/// use vereteno::Config;
///
/// let config = Config {
///     port: 0,
///     ..Config::default()
/// };
///
/// assert_eq!(config.port, 0);
/// assert!(config.validate().is_ok());
/// ```
#[derive(Clone)]
pub struct Config {
    /// IP address on which to bind the listener.
    pub host: IpAddr,
    /// Listener port. Zero requests an operating-system-assigned port.
    pub port: u16,
    /// Optional 32-character hexadecimal secret. Generated at startup when absent.
    pub secret: Option<String>,
    /// Configured datacenter address overrides.
    pub dc_redirects: BTreeMap<i32, Ipv4Addr>,
    /// Requested buffer size in KiB. Must be greater than zero.
    pub buffer_kb: usize,
    /// Configured connection pool size.
    pub pool_size: usize,
    /// Cloudflare fallback configuration flag.
    pub fallback_cloudflare: bool,
    /// Configured Cloudflare domain names.
    pub cloudflare_domains: Vec<String>,
    /// Configured worker domain names.
    pub cloudflare_worker_domains: Vec<String>,
    /// HTTP/2 media configuration flag.
    pub http2_media: bool,
    /// Secure mode configuration flag.
    pub secure: bool,
    /// Optional domain associated with the Fake TLS feature.
    pub fake_tls_domain: Option<String>,
    /// Whether test datacenter selection is requested.
    pub force_test_dc: bool,
    /// PROXY protocol configuration flag.
    pub proxy_protocol: bool,
    /// TCP fallback configuration flag.
    pub tcp_fallback: bool,
    /// Verbose diagnostics configuration flag.
    pub verbose: bool,
    /// Port of the Telegram DC WebSocket endpoint. `None` = 443. Meant for
    /// tests and debugging against a local stand-in for Telegram.
    pub ws_port: Option<u16>,
    /// Use TLS towards the DC WebSocket endpoints (`true` in production).
    pub ws_tls: bool,
    /// Direct datacenter addresses for the TCP fallback (production DCs).
    pub dc_fallback_ips: BTreeMap<i32, Ipv4Addr>,
    /// Direct datacenter addresses for the TCP fallback (test DCs).
    pub dc_fallback_test_ips: BTreeMap<i32, Ipv4Addr>,
    /// Port of the TCP fallback connection.
    pub tcp_fallback_port: u16,
}

impl Default for Config {
    fn default() -> Self {
        let mut dc = BTreeMap::new();
        let relay = Ipv4Addr::new(149, 154, 167, 220);
        dc.insert(2, relay);
        dc.insert(4, relay);
        Self {
            host: DEFAULT_HOST,
            port: DEFAULT_PORT,
            secret: None,
            dc_redirects: dc,
            buffer_kb: DEFAULT_BUFFER_KB,
            pool_size: DEFAULT_POOL_SIZE,
            fallback_cloudflare: true,
            cloudflare_domains: Vec::new(),
            cloudflare_worker_domains: Vec::new(),
            http2_media: true,
            secure: true,
            fake_tls_domain: None,
            force_test_dc: false,
            proxy_protocol: false,
            tcp_fallback: true,
            verbose: false,
            ws_port: None,
            ws_tls: true,
            dc_fallback_ips: crate::dc::default_dc_ips().clone(),
            dc_fallback_test_ips: crate::dc::test_dc_ips().clone(),
            tcp_fallback_port: crate::dc::TCP_PORT,
        }
    }
}

impl Config {
    /// Validate the configured secret and buffer size.
    ///
    /// This operation does not open sockets or perform network I/O.
    /// Additional startup checks may still fail after validation.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ConfigError::InvalidSecret`] through
    /// [`crate::Error::Config`] if a supplied secret is not exactly
    /// 32 ASCII hexadecimal characters.
    ///
    /// Returns [`crate::ConfigError::ZeroBufferSize`] through
    /// [`crate::Error::Config`] if the buffer size is zero.
    pub fn validate(&self) -> crate::Result<()> {
        if let Some(s) = &self.secret {
            if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(crate::ConfigError::InvalidSecret.into());
            }
        }
        if self.buffer_kb == 0 {
            return Err(crate::ConfigError::ZeroBufferSize.into());
        }
        Ok(())
    }
}

/// Decode a string as pairs of hexadecimal digits.
///
/// Returns `None` when a pair cannot be parsed or the input
/// has an odd byte length.
pub(crate) fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("dc_redirects", &self.dc_redirects)
            .field("buffer_kb", &self.buffer_kb)
            .field("pool_size", &self.pool_size)
            .field("fallback_cloudflare", &self.fallback_cloudflare)
            .field("cloudflare_domains", &self.cloudflare_domains)
            .field("cloudflare_worker_domains", &self.cloudflare_worker_domains)
            .field("http2_media", &self.http2_media)
            .field("secure", &self.secure)
            .field("fake_tls_domain", &self.fake_tls_domain)
            .field("force_test_dc", &self.force_test_dc)
            .field("proxy_protocol", &self.proxy_protocol)
            .field("tcp_fallback", &self.tcp_fallback)
            .field("verbose", &self.verbose)
            .field("ws_port", &self.ws_port)
            .field("ws_tls", &self.ws_tls)
            .field("dc_fallback_ips", &self.dc_fallback_ips)
            .field("dc_fallback_test_ips", &self.dc_fallback_test_ips)
            .field("tcp_fallback_port", &self.tcp_fallback_port)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        assert!(Config::default().validate().is_ok());
    }

    #[test]
    fn default_fallback_tables_cover_every_datacenter() {
        let cfg = Config::default();
        for dc in [1, 2, 3, 4, 5, 203] {
            assert!(cfg.dc_fallback_ips.contains_key(&dc), "DC{dc}");
        }
        assert!(cfg.dc_fallback_test_ips.contains_key(&2));
        assert_eq!(cfg.tcp_fallback_port, 443);
    }

    #[test]
    fn default_config_matches_documented_values() {
        let cfg = Config::default();
        assert_eq!(cfg.host, DEFAULT_HOST);
        assert_eq!(cfg.port, DEFAULT_PORT);
        assert_eq!(cfg.buffer_kb, DEFAULT_BUFFER_KB);
        assert_eq!(cfg.pool_size, DEFAULT_POOL_SIZE);
        assert!(cfg.secret.is_none());
        assert!(!cfg.verbose);
    }

    #[test]
    fn valid_hex_secret_is_accepted() {
        let cfg = Config {
            secret: Some("00112233445566778899aabbccddeeff".into()),
            ..Config::default()
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn uppercase_hex_secret_is_accepted() {
        let cfg = Config {
            secret: Some("00112233445566778899AABBCCDDEEFF".into()),
            ..Config::default()
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn invalid_secrets_are_rejected() {
        for secret in [
            "",
            "1234",
            "00112233445566778899aabbccddeef",
            "00112233445566778899aabbccddeeff00",
            "zz112233445566778899aabbccddeeff",
            "invalid-value",
        ] {
            let cfg = Config {
                secret: Some(secret.to_owned()),
                ..Config::default()
            };
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn zero_buffer_is_rejected() {
        let cfg = Config {
            buffer_kb: 0,
            ..Config::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn zero_pool_size_is_allowed() {
        let cfg = Config {
            pool_size: 0,
            ..Config::default()
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn debug_output_redacts_secret() {
        let secret = "00112233445566778899aabbccddeeff";
        let cfg = Config {
            secret: Some(secret.into()),
            ..Config::default()
        };
        let output = format!("{cfg:?}");
        assert!(!output.contains(secret));
        assert!(output.contains("[REDACTED]"));
    }

    #[test]
    fn debug_without_secret_is_supported() {
        let output = format!("{:?}", Config::default());
        assert!(output.contains("Config"));
        assert!(output.contains("None"));
    }

    #[test]
    fn decode_hex_accepts_valid_values() {
        assert_eq!(decode_hex("001122ff"), Some(vec![0x00, 0x11, 0x22, 0xff]));
        assert_eq!(decode_hex("AaBbCcDd"), Some(vec![0xaa, 0xbb, 0xcc, 0xdd]));
    }

    #[test]
    fn decode_hex_rejects_invalid_values() {
        for input in ["0", "abc", "gg", "00zz", "💥", "аа"] {
            assert!(decode_hex(input).is_none(), "accepted {input:?}");
        }
    }

    #[test]
    fn decode_hex_accepts_empty_input() {
        assert_eq!(decode_hex(""), Some(Vec::new()));
    }
}
