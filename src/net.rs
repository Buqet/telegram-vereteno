//! Socket tuning and network options shared by every connection the proxy
//! opens or accepts (port of `set_sock_opts` from proxy/raw_websocket.py).

use tokio::net::TcpStream;

/// Network knobs for outbound connections to Telegram.
#[derive(Debug, Clone, Copy)]
pub struct NetOpts {
    /// `SO_RCVBUF` / `SO_SNDBUF` in bytes; `0` keeps the OS defaults.
    pub buffer_bytes: usize,
    /// Port of the Telegram DC WebSocket endpoint. `None` means 443 with TLS
    /// and 80 without.
    pub ws_port: Option<u16>,
    /// Use TLS for the DC WebSocket endpoints (always on in production).
    pub ws_tls: bool,
}

impl Default for NetOpts {
    fn default() -> Self {
        Self {
            buffer_bytes: 0,
            ws_port: None,
            ws_tls: true,
        }
    }
}

/// Disable Nagle and apply the configured buffer sizes. Failures are
/// ignored: some platforms refuse large buffers, which only costs speed.
pub fn tune_socket(stream: &TcpStream, buffer_bytes: usize) {
    let _ = stream.set_nodelay(true);
    if buffer_bytes > 0 {
        let sock = socket2::SockRef::from(stream);
        let _ = sock.set_recv_buffer_size(buffer_bytes);
        let _ = sock.set_send_buffer_size(buffer_bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tune_socket_sets_nodelay_and_buffers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let _server = listener.accept().await.unwrap();
        tune_socket(&client, 64 * 1024);
        assert!(client.nodelay().unwrap());
        let got = socket2::SockRef::from(&client).recv_buffer_size().unwrap();
        assert!(got > 0);
    }

    #[test]
    fn defaults_use_tls_and_os_buffers() {
        let d = NetOpts::default();
        assert!(d.ws_tls && d.ws_port.is_none() && d.buffer_bytes == 0);
    }
}
