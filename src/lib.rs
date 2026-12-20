pub mod bridge;
pub mod config;
pub mod dc;
pub mod error;
pub mod fallback;
pub mod mtproto;
pub mod net;
pub mod pool;
pub mod runtime;
pub mod server;
pub mod stats;
pub mod ws;

#[cfg(feature = "fake-tls")]
pub mod fake_tls;

#[cfg(feature = "cloudflare")]
pub mod cloudflare;

pub use config::Config;
pub use error::{ConfigError, Error};
pub use runtime::{start, Handle};
pub use stats::Stats;

pub type Result<T> = std::result::Result<T, Error>;
