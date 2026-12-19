
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("secret must be 32 hex chars")]
    InvalidSecret,

    #[error("buffer_kb must be > 0")]
    ZeroBufferSize,

    #[error("built without the {0} feature")]
    MissingFeature(&'static str),
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid config: {0}")]
    Config(#[from] ConfigError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::{ConfigError, Error};
    use crate::Config;
    use std::error::Error as StdError;
    use std::io;

    #[test]
    fn io_error_preserves_kind() {
        let original = io::Error::new(io::ErrorKind::AddrInUse, "address already in use");

        let error = Error::from(original);

        match error {
            Error::Io(inner) => {
                assert_eq!(inner.kind(), io::ErrorKind::AddrInUse);
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn io_error_exposes_original_source() {
        let error = Error::from(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission denied",
        ));

        let source = error.source().expect("missing I/O source");

        let inner = source
            .downcast_ref::<io::Error>()
            .expect("source is not an I/O error");

        assert_eq!(inner.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn configuration_error_conversion_preserves_variant() {
        let error = Error::from(ConfigError::ZeroBufferSize);

        assert!(matches!(error, Error::Config(ConfigError::ZeroBufferSize)));
    }

    #[test]
    fn configuration_error_exposes_source() {
        let error = Error::from(ConfigError::InvalidSecret);

        let source = error.source().expect("missing configuration source");

        assert_eq!(
            source.downcast_ref::<ConfigError>(),
            Some(&ConfigError::InvalidSecret)
        );
    }

    #[test]
    fn configuration_error_display_is_descriptive() {
        let error = Error::from(ConfigError::ZeroBufferSize);

        assert_eq!(error.to_string(), "invalid config: buffer_kb must be > 0");
    }

    #[test]
    fn missing_feature_includes_feature_name() {
        let error = ConfigError::MissingFeature("example-feature");

        assert_eq!(
            error.to_string(),
            "built without the example-feature feature"
        );
    }

    #[test]
    fn invalid_secret_is_not_exposed_in_diagnostics() {
        let secret = "private-invalid-secret-for-testing";

        let cfg = Config {
            secret: Some(secret.to_owned()),
            ..Config::default()
        };

        let error = cfg.validate().unwrap_err();

        assert!(matches!(&error, Error::Config(ConfigError::InvalidSecret)));

        assert!(!error.to_string().contains(secret));
        assert!(!format!("{error:?}").contains(secret));
    }

    #[test]
    fn public_errors_are_send_sync_and_static() {
        fn assert_bounds<T: StdError + Send + Sync + 'static>() {}

        assert_bounds::<Error>();
        assert_bounds::<ConfigError>();
    }
}
