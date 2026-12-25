//! An asynchronous Rust library and command-line application for an
//! MTProto WebSocket bridge.
//!
//! Vereteno provides a Tokio-based runtime, typed configuration,
//! runtime statistics and an API for embedding the service in another
//! Rust application.
//!
//! This is a pre-1.0 release. Public interfaces and implementation
//! details may change between releases.
//!
//! # Overview
//!
//! | Item | Purpose |
//! |------|---------|
//! | [`Config`] | Runtime configuration and validation |
//! | [`start()`] | Start a configured service instance |
//! | [`Handle`] | Inspect and stop a running instance |
//! | [`Stats`] | Read runtime counter snapshots |
//! | [`ConfigError`] | Configuration validation errors |
//! | [`Error`] | Public library error type |
//! | [`Result`] | Result alias used by the public API |
//!
//! # Configuration
//!
//! The default configuration binds to the IPv4 loopback interface.
//! Configuration values can be inspected and validated without
//! starting the asynchronous runtime.
//!
//! ```
//! use vereteno::Config;
//!
//! let config = Config::default();
//!
//! assert!(config.host.is_loopback());
//! assert_eq!(config.port, 1443);
//! assert_eq!(config.buffer_kb, 256);
//! assert_eq!(config.pool_size, 4);
//! assert!(config.validate().is_ok());
//! ```
//!
//! # Embedding
//!
//! Call [`start()`] from a Tokio runtime with I/O and timer support.
//! Retain the returned [`Handle`] for the lifetime of the instance.
//!
//! ```no_run
//! use vereteno::{start, Config};
//!
//! # async fn run() -> vereteno::Result<()> {
//! let config = Config {
//!     port: 0,
//!     ..Config::default()
//! };
//!
//! let handle = start(config).await?;
//! let address = handle.local_addr();
//! let snapshot = handle.stats();
//!
//! println!("Listening on {address}");
//! println!("Active sessions: {}", snapshot.connections_active);
//!
//! handle.stop().await;
//! # Ok(())
//! # }
//! ```
//!
//! A port of zero requests an operating-system-assigned port.
//! Use [`Handle::local_addr`] to obtain the actual bound address.
//!
//! # Error handling
//!
//! Configuration errors can be matched without parsing error strings.
//!
//! ```
//! use vereteno::{Config, ConfigError, Error};
//!
//! let config = Config {
//!     secret: Some("invalid".into()),
//!     ..Config::default()
//! };
//!
//! assert!(matches!(
//!     config.validate(),
//!     Err(Error::Config(ConfigError::InvalidSecret))
//! ));
//! ```
//!
//! Both public error enums are non-exhaustive. Downstream code should
//! account for additional variants in future releases.
//!
//! # Lifecycle
//!
//! Each successful call to [`start()`] returns an instance handle.
//! Use [`Handle::stop`] when shutdown completion must be awaited.
//! Dropping the handle does not synchronously wait for shutdown.
//!
//! # Statistics
//!
//! [`Handle::stats`] returns an owned snapshot of the runtime counters.
//! Individual counters are read independently and can change while
//! a snapshot is being collected.
//!
//! Statistics are intended for monitoring rather than transactional
//! accounting.
//!
//! # Sensitive data
//!
//! Configuration debug output redacts the configured secret.
//! Values returned by [`Handle::secret`] and [`Handle::links`] are
//! sensitive and should not be included in logs, public issue reports
//! or diagnostic attachments.
//!
//! # Cargo features
//!
//! | Feature | Description |
//! |---------|-------------|
//! | `cli` | Command-line application and its runtime dependencies |
//! | `fake-tls` | Optional Fake TLS module |
//! | `cloudflare` | Optional Cloudflare module |
//! | `http2` | HTTP/2 dependencies; enables `cloudflare` |
//!
//! All four features are enabled by default. Library consumers can
//! disable default features when selecting a smaller dependency set.
//!
//! # Toolchain
//!
//! The crate uses Rust edition 2021 and declares Rust 1.85 as its
//! minimum supported Rust version.
//!
//! The primary development target is `x86_64-pc-windows-gnu`.

mod bridge;
pub mod config;
mod dc;
pub mod error;
mod fallback;
mod mtproto;
mod net;
mod pool;
pub mod runtime;
mod server;
pub mod stats;
mod ws;

#[cfg(feature = "fake-tls")]
mod fake_tls;

#[cfg(feature = "cloudflare")]
mod cloudflare;

#[doc(inline)]
pub use config::Config;
#[doc(inline)]
pub use error::{ConfigError, Error};
#[doc(inline)]
pub use runtime::{start, Handle};
#[doc(inline)]
pub use stats::Stats;

/// Result type used by the public Vereteno API.
///
/// The error component is [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
