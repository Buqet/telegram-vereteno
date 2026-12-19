use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

pub const DEFAULT_HOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

pub const DEFAULT_PORT: u16 = 1443;

pub const DEFAULT_BUFFER_KB: usize = 256;

pub const DEFAULT_POOL_SIZE: usize = 4;

#[derive(Clone)]
pub struct Config {
    pub host: IpAddr,
    pub port: u16,
    pub secret: Option<String>,
    pub dc_redirects: BTreeMap<i32, Ipv4Addr>,
    pub buffer_kb: usize,
    pub pool_size: usize,
    pub fallback_cloudflare: bool,
    pub cloudflare_domains: Vec<String>,
    pub cloudflare_worker_domains: Vec<String>,
    pub http2_media: bool,
    pub secure: bool,
    pub fake_tls_domain: Option<String>,
    pub force_test_dc: bool,
    pub proxy_protocol: bool,
    pub tcp_fallback: bool,
    pub verbose: bool,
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
        }
    }
}

impl Config {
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

pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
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
