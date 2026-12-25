//! Integration tests for the supported public library interface.
//!
//! These tests intentionally use only externally accessible items.

use std::error::Error as StdError;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::timeout;
use vereteno::config::{DEFAULT_BUFFER_KB, DEFAULT_HOST, DEFAULT_POOL_SIZE, DEFAULT_PORT};
use vereteno::{start, Config, ConfigError, Error, Handle, Stats};

const STEP: Duration = Duration::from_secs(5);

fn assert_send_sync<T: Send + Sync>() {}

fn assert_copy_eq<T: Copy + Eq>() {}

fn assert_error<T: StdError + Send + Sync + 'static>() {}

fn assert_start_future<F>(_: F)
where
    F: Future<Output = vereteno::Result<Handle>>,
{
}

#[test]
fn public_config_paths_are_compatible() {
    let config: vereteno::config::Config = Config::default();

    let root_config: Config = config.clone();

    assert_eq!(config.host, root_config.host);
    assert_eq!(config.port, root_config.port);

    let stats: vereteno::stats::Stats = Stats::default();

    assert_eq!(stats, Stats::default());

    let error: vereteno::error::ConfigError = ConfigError::InvalidSecret;

    assert_eq!(error, ConfigError::InvalidSecret);
}

#[test]
fn public_defaults_match_configuration() {
    let config = Config::default();

    assert_eq!(config.host, DEFAULT_HOST);
    assert_eq!(config.port, DEFAULT_PORT);
    assert_eq!(config.buffer_kb, DEFAULT_BUFFER_KB);
    assert_eq!(config.pool_size, DEFAULT_POOL_SIZE);

    assert!(config.host.is_loopback());
    assert!(config.validate().is_ok());
}

#[test]
fn public_result_alias_preserves_error_type() {
    fn accept_standard_result(result: std::result::Result<u32, Error>) -> vereteno::Result<u32> {
        result
    }

    let success = accept_standard_result(Ok(42));

    assert!(matches!(success, Ok(42)));

    let failure: vereteno::Result<u32> = Err(ConfigError::ZeroBufferSize.into());

    assert!(matches!(
        failure,
        Err(Error::Config(ConfigError::ZeroBufferSize))
    ));
}

#[test]
fn public_errors_preserve_sources() {
    let config_error = Error::from(ConfigError::InvalidSecret);

    let source =
        StdError::source(&config_error).expect("configuration error source must be preserved");

    assert_eq!(
        source.downcast_ref::<ConfigError>(),
        Some(&ConfigError::InvalidSecret)
    );

    let io_error = Error::from(std::io::Error::from(std::io::ErrorKind::AddrInUse));

    let source = StdError::source(&io_error).expect("I/O error source must be preserved");

    let original = source
        .downcast_ref::<std::io::Error>()
        .expect("expected an I/O error");

    assert_eq!(original.kind(), std::io::ErrorKind::AddrInUse);
}

#[test]
fn public_config_debug_redacts_secret() {
    let synthetic_secret = "0123456789abcdef0123456789abcdef";

    let config = Config {
        secret: Some(synthetic_secret.to_owned()),
        ..Config::default()
    };

    let normal = format!("{config:?}");
    let pretty = format!("{config:#?}");

    assert!(!normal.contains(synthetic_secret));
    assert!(!pretty.contains(synthetic_secret));

    assert!(normal.contains("[REDACTED]"));
    assert!(pretty.contains("[REDACTED]"));
}

#[test]
fn public_validation_reports_invalid_secret() {
    let config = Config {
        secret: Some("invalid".into()),
        ..Config::default()
    };

    let result: vereteno::Result<()> = config.validate();

    assert!(matches!(
        result,
        Err(Error::Config(ConfigError::InvalidSecret))
    ));
}

#[test]
fn public_stats_snapshot_contract() {
    let mut original = Stats::default();

    original.connections_total = 12;
    original.connections_active = 3;
    original.bytes_up = 1024;
    original.bytes_down = 4096;

    let snapshot = original;

    original.connections_total = 99;

    assert_eq!(snapshot.connections_total, 12);
    assert_eq!(snapshot.connections_active, 3);
    assert_eq!(snapshot.bytes_up, 1024);
    assert_eq!(snapshot.bytes_down, 4096);

    assert_ne!(original, snapshot);
    assert!(snapshot.byte_counters_available());

    let summary: String = snapshot.summary();

    assert!(!summary.is_empty());
}

#[test]
fn public_stats_fields_are_accessible() {
    let stats = Stats::default();

    let fields: [u64; 15] = [
        stats.connections_total,
        stats.connections_active,
        stats.connections_ws,
        stats.connections_tcp_fallback,
        stats.connections_cfproxy,
        stats.connections_fronting,
        stats.connections_bad,
        stats.connections_masked,
        stats.ws_errors,
        stats.bytes_up,
        stats.bytes_down,
        stats.pool_hits,
        stats.pool_misses,
        stats.cf_pool_hits,
        stats.cf_pool_misses,
    ];

    assert_eq!(fields, [0; 15]);
}

#[test]
fn public_api_trait_contracts() {
    assert_send_sync::<Config>();
    assert_send_sync::<Stats>();
    assert_send_sync::<Handle>();

    assert_copy_eq::<Stats>();
    assert_copy_eq::<ConfigError>();

    assert_error::<Error>();
    assert_error::<ConfigError>();
}

#[test]
fn public_handle_method_signatures() {
    let _: fn(&Handle) -> SocketAddr = Handle::local_addr;
    let _: fn(&Handle) -> &str = Handle::secret;
    let _: fn(&Handle) -> &[String] = Handle::links;
    let _: fn(&Handle) -> Stats = Handle::stats;

    let _: fn(&vereteno::runtime::Handle) -> SocketAddr = Handle::local_addr;

    assert_start_future(start(Config::default()));
    assert_start_future(vereteno::runtime::start(Config::default()));
}

#[tokio::test]
async fn invalid_configuration_is_rejected_before_startup() {
    let config = Config {
        port: 0,
        secret: Some("invalid".into()),
        ..Config::default()
    };

    let result = timeout(STEP, start(config))
        .await
        .expect("invalid configuration must return promptly");

    assert!(matches!(
        result,
        Err(Error::Config(ConfigError::InvalidSecret))
    ));
}

#[tokio::test]
async fn independent_instances_have_independent_listeners() {
    let config = Config {
        port: 0,
        ..Config::default()
    };

    let first = timeout(STEP, start(config.clone()))
        .await
        .expect("first startup timed out")
        .expect("first startup failed");

    let second = timeout(STEP, start(config))
        .await
        .expect("second startup timed out")
        .expect("second startup failed");

    assert!(first.local_addr().ip().is_loopback());
    assert!(second.local_addr().ip().is_loopback());

    assert_ne!(first.local_addr().port(), 0);
    assert_ne!(second.local_addr().port(), 0);

    assert_ne!(first.local_addr(), second.local_addr());

    let second_addr = second.local_addr();

    timeout(STEP, first.stop())
        .await
        .expect("first shutdown timed out");

    assert_eq!(second.local_addr(), second_addr);

    timeout(STEP, second.stop())
        .await
        .expect("second shutdown timed out");
}
