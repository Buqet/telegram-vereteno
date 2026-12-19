use vereteno::Config;

#[test]
fn public_config_defaults() {
    let c = Config::default();
    assert_eq!(c.port, 1443);
    assert_eq!(c.buffer_kb, 256);
    assert_eq!(c.pool_size, 4);
    assert!(c.http2_media && c.fallback_cloudflare && c.secure);
    assert!(c.tcp_fallback);
}

#[test]
fn rejects_bad_secret() {
    let c = Config {
        secret: Some("xyz".into()),
        ..Config::default()
    };
    assert!(c.validate().is_err());
}
