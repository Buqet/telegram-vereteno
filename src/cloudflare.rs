use crate::config::Config;
use crate::ws::{self, AsyncStream, WebSocket, WsError};
use std::fmt;
use std::time::Duration;

const DEFAULT_PATH: &str = "/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflareWsEndpoint {
    pub host: String,
    pub path: String,
}

#[derive(Debug)]
pub enum CloudflareError {
    NoEndpoints,
    InvalidEndpoint {
        endpoint: String,
        reason: &'static str,
    },
    AllEndpointsFailed {
        attempts: usize,
        last_error: WsError,
    },
}

impl fmt::Display for CloudflareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoEndpoints => write!(f, "no Cloudflare WebSocket endpoints configured"),
            Self::InvalidEndpoint { endpoint, reason } => {
                write!(f, "invalid WebSocket endpoint {endpoint:?}: {reason}")
            }
            Self::AllEndpointsFailed {
                attempts,
                last_error,
            } => {
                write!(
                    f,
                    "all {attempts} WebSocket endpoint attempts failed: {last_error}"
                )
            }
        }
    }
}

impl std::error::Error for CloudflareError {}

impl CloudflareWsEndpoint {
    pub fn parse(input: &str) -> Result<Self, CloudflareError> {
        let invalid = |reason| CloudflareError::InvalidEndpoint {
            endpoint: input.to_owned(),
            reason,
        };
        let value = input.trim();
        if value.is_empty() {
            return Err(invalid("empty endpoint"));
        }
        let value = if let Some(rest) = value.strip_prefix("wss://") {
            rest
        } else if let Some(rest) = value.strip_prefix("https://") {
            rest
        } else if value.contains("://") {
            return Err(invalid("only wss:// and https:// are supported"));
        } else {
            value
        };
        if value.chars().any(|ch| matches!(ch, '?' | '#' | '@')) {
            return Err(invalid("query, fragment, and user-info are not allowed"));
        }
        let (authority, path) = match value.split_once('/') {
            Some((host, rest)) => (host, format!("/{rest}")),
            None => (value, DEFAULT_PATH.to_owned()),
        };
        if authority.is_empty() || authority.contains(':') {
            return Err(invalid("expected a DNS hostname without a port"));
        }
        if authority.len() > 253
            || authority.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(invalid("invalid DNS hostname"));
        }
        if !path.starts_with('/') || path.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(invalid("invalid request path"));
        }
        Ok(Self {
            host: authority.to_ascii_lowercase(),
            path,
        })
    }

    pub async fn connect(
        &self,
        timeout: Duration,
    ) -> Result<WebSocket<Box<dyn AsyncStream>>, WsError> {
        ws::connect(&ws::ConnectOptions {
            connect_host: &self.host,
            domain: &self.host,
            sni: None,
            path: &self.path,
            secure: true,
            port: None,
            buffer_bytes: 0,
            timeout,
        })
        .await
    }
}

pub async fn connect_first(
    endpoints: &[String],
    timeout: Duration,
) -> Result<WebSocket<Box<dyn AsyncStream>>, CloudflareError> {
    if endpoints.is_empty() {
        return Err(CloudflareError::NoEndpoints);
    }

    let mut attempts = 0;
    let mut last_error = None;
    for raw in endpoints {
        let endpoint = CloudflareWsEndpoint::parse(raw)?;
        attempts += 1;
        match endpoint.connect(timeout).await {
            Ok(socket) => return Ok(socket),
            Err(error) => {
                tracing::debug!(host = %endpoint.host, error = %error, "configured WebSocket endpoint failed");
                last_error = Some(error);
            }
        }
    }

    Err(CloudflareError::AllEndpointsFailed {
        attempts,
        last_error: last_error.expect("non-empty endpoint list has an attempt"),
    })
}

pub async fn connect_configured(
    config: &Config,
    timeout: Duration,
) -> Result<WebSocket<Box<dyn AsyncStream>>, CloudflareError> {
    let endpoints: Vec<String> = config
        .cloudflare_domains
        .iter()
        .chain(config.cloudflare_worker_domains.iter())
        .cloned()
        .collect();
    connect_first(&endpoints, timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bare_host_and_secure_urls() {
        assert_eq!(
            CloudflareWsEndpoint::parse("edge.example.com").unwrap(),
            CloudflareWsEndpoint {
                host: "edge.example.com".into(),
                path: "/".into()
            }
        );
        assert_eq!(
            CloudflareWsEndpoint::parse("wss://EDGE.example.com/tunnel").unwrap(),
            CloudflareWsEndpoint {
                host: "edge.example.com".into(),
                path: "/tunnel".into()
            }
        );
        assert_eq!(
            CloudflareWsEndpoint::parse("https://edge.example.com/api/ws")
                .unwrap()
                .path,
            "/api/ws"
        );
    }

    #[test]
    fn rejects_unsafe_or_ambiguous_endpoint_forms() {
        for value in [
            "",
            "http://edge.example.com",
            "ws://edge.example.com",
            "https://user@edge.example.com/path",
            "https://edge.example.com:8443/path",
            "https://edge.example.com/path?token=x",
            "https://bad host/path",
            "https://-bad.example/path",
        ] {
            assert!(
                CloudflareWsEndpoint::parse(value).is_err(),
                "accepted {value:?}"
            );
        }
    }

    #[tokio::test]
    async fn empty_endpoint_list_is_reported() {
        match connect_first(&[], Duration::from_millis(50)).await {
            Err(CloudflareError::NoEndpoints) => {}
            _ => panic!("expected NoEndpoints"),
        }
    }
}

#[cfg(feature = "http2")]
#[derive(Debug)]
pub enum CloudflareH2Error {
    NoEndpoints,
    InvalidEndpoint {
        endpoint: String,
        reason: &'static str,
    },
    Io(std::io::Error),
    Protocol(String),
    Rejected {
        status: http::StatusCode,
    },
    Timeout,
}

#[cfg(feature = "http2")]
impl fmt::Display for CloudflareH2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoEndpoints => write!(f, "no HTTP/2 endpoints configured"),
            Self::InvalidEndpoint { endpoint, reason } => {
                write!(f, "invalid HTTP/2 endpoint {endpoint:?}: {reason}")
            }
            Self::Io(error) => write!(f, "HTTP/2 I/O error: {error}"),
            Self::Protocol(error) => write!(f, "HTTP/2 protocol error: {error}"),
            Self::Rejected { status } => write!(f, "HTTP/2 endpoint rejected stream: {status}"),
            Self::Timeout => write!(f, "HTTP/2 connection timed out"),
        }
    }
}

#[cfg(feature = "http2")]
impl std::error::Error for CloudflareH2Error {}

#[cfg(feature = "http2")]
pub struct Http2Tunnel {
    send: h2::SendStream<bytes::Bytes>,
    recv: h2::RecvStream,
    pending: bytes::Bytes,
    send_closed: bool,
    recv_closed: bool,
}

#[cfg(feature = "http2")]
impl tokio::io::AsyncRead for Http2Tunnel {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use bytes::Buf;
        if out.remaining() == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        loop {
            if !self.pending.is_empty() {
                let count = out.remaining().min(self.pending.len());
                out.put_slice(&self.pending[..count]);
                self.pending.advance(count);
                let _ = self.recv.flow_control().release_capacity(count);
                return std::task::Poll::Ready(Ok(()));
            }
            if self.recv_closed {
                return std::task::Poll::Ready(Ok(()));
            }
            match self.recv.poll_data(cx) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(None) => {
                    self.recv_closed = true;
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Ready(Some(Err(error))) => {
                    self.recv_closed = true;
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        error.to_string(),
                    )));
                }
                std::task::Poll::Ready(Some(Ok(data))) => {
                    self.pending = data;
                }
            }
        }
    }
}

#[cfg(feature = "http2")]
impl tokio::io::AsyncWrite for Http2Tunnel {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        input: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.send_closed {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "HTTP/2 request stream is closed",
            )));
        }
        if input.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(input.len());
        match self.send.poll_capacity(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "HTTP/2 peer closed the request stream",
            ))),
            std::task::Poll::Ready(Some(Err(error))) => std::task::Poll::Ready(Err(
                std::io::Error::new(std::io::ErrorKind::ConnectionAborted, error.to_string()),
            )),
            std::task::Poll::Ready(Some(Ok(0))) => std::task::Poll::Pending,
            std::task::Poll::Ready(Some(Ok(capacity))) => {
                let count = capacity.min(input.len());
                match self
                    .send
                    .send_data(bytes::Bytes::copy_from_slice(&input[..count]), false)
                {
                    Ok(()) => std::task::Poll::Ready(Ok(count)),
                    Err(error) => std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        error.to_string(),
                    ))),
                }
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.send_closed {
            self.send_closed = true;
            if let Err(error) = self.send.send_data(bytes::Bytes::new(), true) {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    error.to_string(),
                )));
            }
        }
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "http2")]
pub async fn connect_h2(
    raw_endpoint: &str,
    timeout: Duration,
) -> Result<Http2Tunnel, CloudflareH2Error> {
    use rustls::pki_types::ServerName;
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    let endpoint = CloudflareWsEndpoint::parse(raw_endpoint).map_err(|error| match error {
        CloudflareError::InvalidEndpoint { endpoint, reason } => {
            CloudflareH2Error::InvalidEndpoint { endpoint, reason }
        }
        _ => CloudflareH2Error::NoEndpoints,
    })?;

    let operation = async {
        let tcp = TcpStream::connect((endpoint.host.as_str(), 443))
            .await
            .map_err(CloudflareH2Error::Io)?;
        tcp.set_nodelay(true).map_err(CloudflareH2Error::Io)?;

        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| CloudflareH2Error::Protocol(error.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];

        let server_name = ServerName::try_from(endpoint.host.clone())
            .map_err(|error| CloudflareH2Error::Protocol(error.to_string()))?;
        let tls = TlsConnector::from(std::sync::Arc::new(tls_config))
            .connect(server_name, tcp)
            .await
            .map_err(CloudflareH2Error::Io)?;
        if tls.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
            return Err(CloudflareH2Error::Protocol(
                "server did not negotiate the h2 ALPN protocol".into(),
            ));
        }

        let (sender, connection) = h2::client::handshake(tls)
            .await
            .map_err(|error| CloudflareH2Error::Protocol(error.to_string()))?;
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(error = %error, "HTTP/2 connection ended");
            }
        });
        let mut sender = sender
            .ready()
            .await
            .map_err(|error| CloudflareH2Error::Protocol(error.to_string()))?;

        let uri = format!("https://{}{}", endpoint.host, endpoint.path);
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/octet-stream")
            .header("x-vereteno-transport", "stream-v1")
            .body(())
            .map_err(|error| CloudflareH2Error::Protocol(error.to_string()))?;
        let (response, send) = sender
            .send_request(request, false)
            .map_err(|error| CloudflareH2Error::Protocol(error.to_string()))?;
        let response = response
            .await
            .map_err(|error| CloudflareH2Error::Protocol(error.to_string()))?;
        if response.status() != http::StatusCode::OK {
            return Err(CloudflareH2Error::Rejected {
                status: response.status(),
            });
        }
        let recv = response.into_body();
        Ok(Http2Tunnel {
            send,
            recv,
            pending: bytes::Bytes::new(),
            send_closed: false,
            recv_closed: false,
        })
    };

    tokio::time::timeout(timeout, operation)
        .await
        .map_err(|_| CloudflareH2Error::Timeout)?
}

#[cfg(feature = "http2")]
pub async fn connect_h2_first(
    endpoints: &[String],
    timeout: Duration,
) -> Result<Http2Tunnel, CloudflareH2Error> {
    if endpoints.is_empty() {
        return Err(CloudflareH2Error::NoEndpoints);
    }
    let mut last_error = None;
    for endpoint in endpoints {
        match connect_h2(endpoint, timeout).await {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                tracing::debug!(endpoint = %endpoint, error = %error, "configured HTTP/2 endpoint failed");
                last_error = Some(error);
            }
        }
    }
    Err(last_error.expect("non-empty endpoint list has an attempt"))
}

#[cfg(feature = "http2")]
pub async fn connect_h2_configured(
    config: &Config,
    timeout: Duration,
) -> Result<Http2Tunnel, CloudflareH2Error> {
    let endpoints: Vec<String> = config
        .cloudflare_domains
        .iter()
        .chain(config.cloudflare_worker_domains.iter())
        .cloned()
        .collect();
    connect_h2_first(&endpoints, timeout).await
}

#[cfg(all(test, feature = "http2"))]
mod h2_tests {
    use super::*;

    #[test]
    fn h2_stream_contract_is_explicit_and_endpoint_parser_is_shared() {
        let endpoint = CloudflareWsEndpoint::parse("https://edge.example.com/stream").unwrap();
        assert_eq!(endpoint.host, "edge.example.com");
        assert_eq!(endpoint.path, "/stream");
    }

    #[tokio::test]
    async fn h2_empty_endpoint_list_is_reported() {
        assert!(matches!(
            connect_h2_first(&[], Duration::from_millis(50)).await,
            Err(CloudflareH2Error::NoEndpoints)
        ));
    }
}
