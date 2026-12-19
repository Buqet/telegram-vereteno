use clap::Parser;
use std::net::IpAddr;
use vereteno::config::{DEFAULT_BUFFER_KB, DEFAULT_HOST, DEFAULT_POOL_SIZE, DEFAULT_PORT};
use vereteno::Config;

#[derive(Parser)]
#[command(name = "vereteno", version, about)]
struct Cli {
    #[arg(long, default_value_t = DEFAULT_HOST)]
    host: IpAddr,
    #[arg(long, default_value_t = DEFAULT_PORT)]
    port: u16,
    #[arg(long)]
    secret: Option<String>,
    #[arg(long = "dc-ip", value_name = "DC:IP")]
    dc_ip: Vec<String>,
    #[arg(short, long)]
    verbose: bool,
    #[arg(long, default_value_t = DEFAULT_BUFFER_KB)]
    buf_kb: usize,
    #[arg(long, default_value_t = DEFAULT_POOL_SIZE)]
    pool_size: usize,
    #[arg(long = "cfproxy-domain", value_name = "DOMAIN")]
    cfproxy_domain: Vec<String>,
    #[arg(long = "cfproxy-worker-domain", value_name = "DOMAIN")]
    cfproxy_worker_domain: Vec<String>,
    #[arg(long)]
    no_h2: bool,
    #[arg(long)]
    no_cfproxy: bool,
    #[arg(long)]
    no_secure: bool,
    #[arg(long, value_name = "DOMAIN", default_value = "")]
    fake_tls_domain: String,
    #[arg(long)]
    force_test_dc: bool,
    #[arg(long)]
    proxy_protocol: bool,
    #[arg(long)]
    no_tcp_fallback: bool,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(if cli.verbose { "debug" } else { "info" })
        .init();

    let mut cfg = Config {
        host: cli.host,
        port: cli.port,
        secret: cli.secret,
        buffer_kb: cli.buf_kb,
        pool_size: cli.pool_size,
        fallback_cloudflare: !cli.no_cfproxy,
        cloudflare_domains: cli.cfproxy_domain,
        cloudflare_worker_domains: cli.cfproxy_worker_domain,
        http2_media: !cli.no_h2,
        secure: !cli.no_secure,
        fake_tls_domain: (!cli.fake_tls_domain.is_empty()).then_some(cli.fake_tls_domain),
        force_test_dc: cli.force_test_dc,
        proxy_protocol: cli.proxy_protocol,
        tcp_fallback: !cli.no_tcp_fallback,
        verbose: cli.verbose,
        ..Config::default()
    };
    for entry in cli.dc_ip {
        let (dc, ip) = entry.split_once(':').ok_or("--dc-ip expects DC:IP")?;
        cfg.dc_redirects.insert(dc.parse()?, ip.parse()?);
    }

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let handle = vereteno::start(cfg).await?;
        tracing::info!("listening on {}", handle.local_addr());
        tracing::info!("secret: {}", handle.secret());
        for link in handle.links() {
            tracing::info!("link: {link}");
        }
        tokio::signal::ctrl_c().await?;
        handle.stop().await;
        Ok::<_, Box<dyn std::error::Error>>(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn cli_defaults_match_library_defaults() {
        let cli = Cli::try_parse_from(["vereteno"]).unwrap();
        let cfg = Config::default();
        assert_eq!(cli.host, cfg.host);
        assert_eq!(cli.port, cfg.port);
        assert_eq!(cli.buf_kb, cfg.buffer_kb);
        assert_eq!(cli.pool_size, cfg.pool_size);
        assert_eq!(cli.verbose, cfg.verbose);
        assert_eq!(cli.secret, cfg.secret);
        assert_eq!(!cli.no_secure, cfg.secure);
        assert_eq!(!cli.no_h2, cfg.http2_media);
        assert_eq!(!cli.no_cfproxy, cfg.fallback_cloudflare);
        assert_eq!(!cli.no_tcp_fallback, cfg.tcp_fallback);
        assert_eq!(cli.proxy_protocol, cfg.proxy_protocol);
        assert_eq!(cli.force_test_dc, cfg.force_test_dc);
    }

    #[test]
    fn cli_accepts_valid_host() {
        let cli = Cli::try_parse_from(["vereteno", "--host", "127.0.0.1"]).unwrap();
        assert_eq!(cli.host, DEFAULT_HOST);
    }

    #[test]
    fn cli_rejects_invalid_host() {
        let result = Cli::try_parse_from(["vereteno", "--host", "not-an-ip"]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_rejects_out_of_range_port() {
        let result = Cli::try_parse_from(["vereteno", "--port", "65536"]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_accepts_verbose_flag() {
        let cli = Cli::try_parse_from(["vereteno", "--verbose"]).unwrap();
        assert!(cli.verbose);
    }

    #[test]
    fn cli_rejects_unknown_arguments() {
        let result = Cli::try_parse_from(["vereteno", "--unknown-option"]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_help_is_available() {
        let result = Cli::try_parse_from(["vereteno", "--help"]);
        assert!(matches!(
            result,
            Err(ref error)
                if error.kind() == clap::error::ErrorKind::DisplayHelp
        ));
    }

    #[test]
    fn cli_version_is_available() {
        let result = Cli::try_parse_from(["vereteno", "--version"]);
        assert!(matches!(
            result,
            Err(ref error)
                if error.kind() == clap::error::ErrorKind::DisplayVersion
        ));
    }
}
