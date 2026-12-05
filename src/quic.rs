//! QUIC transport of a Connection (PROTOCOL.md §6.1, §7.1, §8.2, §13.3); TLS: `tls`.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Connection, Endpoint, EndpointConfig, Incoming, TransportConfig, VarInt};
use socket2::{Domain, Protocol, Socket, Type};

use crate::identity::ServerKey;
use crate::tls::{self, ServerKeyCheck};
use crate::wire::Code;

/// QUIC version 1 (RFC 9000); no other version is offered or accepted.
const QUIC_V1: u32 = 1;

/// QUIC idle timeout (§13.3).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// The Client sends PING after this idle time, so an idle terminal keeps its Connection.
pub const KEEP_ALIVE: Duration = Duration::from_secs(15);

/// Error code of a regular close (§13.2).
pub const NO_ERROR: VarInt = VarInt::from_u32(0);

#[derive(Debug)]
pub enum Error {
    Runtime(io::Error),
    Bind { addr: SocketAddr, source: io::Error },
    Connect(quinn::ConnectError),
    Connection(quinn::ConnectionError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime(e) => write!(f, "async runtime: {e}"),
            Self::Bind { addr, source } => write!(f, "{addr}: {source}"),
            Self::Connect(e) => e.fmt(f),
            Self::Connection(e) => fmt_connection_error(e, f),
        }
    }
}

/// The reason phrase of a close comes from the peer (§13.1): it is shown escaped, so
/// it cannot inject line breaks or terminal control sequences. quinn's own Display
/// writes it unchanged.
fn fmt_connection_error(e: &quinn::ConnectionError, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let reason = |bytes: &[u8]| match bytes {
        [] => String::new(),
        _ => format!(", reason {:?}", String::from_utf8_lossy(bytes)),
    };
    match e {
        quinn::ConnectionError::ConnectionClosed(close) => write!(
            f,
            "closed by the peer: {}{}",
            close.error_code,
            reason(&close.reason)
        ),
        quinn::ConnectionError::ApplicationClosed(close) => {
            let code = close.error_code.into_inner();
            match Code::from_value(code) {
                Some(name) => write!(f, "closed by the peer: {}", name.name())?,
                None => write!(f, "closed by the peer: code {code}")?,
            }
            f.write_str(&reason(&close.reason))
        }
        other => fmt::Display::fmt(other, f),
    }
}

impl std::error::Error for Error {}

/// Async runtime that drives the QUIC Endpoints.
pub fn runtime() -> Result<tokio::runtime::Runtime, Error> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(Error::Runtime)
}

/// Server Endpoint on `addr`; `[::]` also accepts IPv4 (dual-stack). Needs the runtime.
pub fn listen(addr: SocketAddr, key: &ServerKey) -> Result<Endpoint, Error> {
    listen_on(
        addr,
        bind(addr).map_err(|source| Error::Bind { addr, source })?,
        key,
    )
}

pub(crate) fn listen_on(
    addr: SocketAddr,
    socket: UdpSocket,
    key: &ServerKey,
) -> Result<Endpoint, Error> {
    let tls = QuicServerConfig::try_from(tls::server_config(key)).expect("suites usable for QUIC");
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(tls));
    config.transport_config(Arc::new(transport(1)));
    // §6.1: a Server MUST NOT disable active migration.
    config.migration(true);
    endpoint_on(addr, Some(config), socket)
}

/// Completes the handshake of an incoming Connection.
pub async fn accept(incoming: Incoming) -> Result<Connection, Error> {
    incoming.await.map_err(Error::Connection)
}

/// Client Endpoint for Connections to `server`: the unspecified address of its
/// family, port 0. Needs the runtime.
pub fn client(server: SocketAddr) -> Result<Endpoint, Error> {
    endpoint(unspecified(server), None)
}

/// The unspecified address of the family of `server`, port 0: the system picks the
/// source address for each packet.
fn unspecified(server: SocketAddr) -> SocketAddr {
    match server {
        SocketAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
        SocketAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
    }
}

/// The address this computer would send to `server` from now; an error without a
/// route. Connecting a UDP socket only looks up the route: nothing is sent.
pub fn route_source(server: SocketAddr) -> io::Result<IpAddr> {
    let socket = UdpSocket::bind(unspecified(server))?;
    socket.connect(server)?;
    Ok(socket.local_addr()?.ip())
}

/// Moves the Connections of a Client Endpoint to a new socket: an active migration
/// (§6.1). Each continues with a new connection ID, as RFC 9000 §9.5 requires for a
/// new address, and sends a PING at once, which tells the Server the new address.
pub fn rebind(endpoint: &Endpoint, server: SocketAddr) -> io::Result<()> {
    endpoint.rebind(bind(unspecified(server))?)
}

/// Connects to the Server at `addr`; `check` decides on its key. `server_name` is
/// the host as the user gave it: a DNS name is sent as SNI, an IP address is not (§6.4).
pub async fn connect(
    endpoint: &Endpoint,
    addr: SocketAddr,
    server_name: &str,
    check: Arc<ServerKeyCheck>,
    require_hybrid: bool,
) -> Result<Connection, Error> {
    connect_tls(
        endpoint,
        addr,
        server_name,
        tls::client_config(check, require_hybrid),
    )
    .await
}

async fn connect_tls(
    endpoint: &Endpoint,
    addr: SocketAddr,
    server_name: &str,
    tls: rustls::ClientConfig,
) -> Result<Connection, Error> {
    let tls = QuicClientConfig::try_from(tls).expect("suites usable for QUIC");
    let mut config = quinn::ClientConfig::new(Arc::new(tls));
    let mut transport = transport(0);
    transport.keep_alive_interval(Some(KEEP_ALIVE));
    config.transport_config(Arc::new(transport));
    config.version(QUIC_V1);
    endpoint
        .connect_with(config, addr, server_name)
        .map_err(Error::Connect)?
        .await
        .map_err(Error::Connection)
}

/// Transport parameters; `bidi_streams` is the initial stream limit for the peer.
pub(crate) fn transport(bidi_streams: u32) -> TransportConfig {
    let mut transport = TransportConfig::default();
    // §7.1: bidirectional streams only.
    transport.max_concurrent_uni_streams(VarInt::from_u32(0));
    // §8.2: until authentication the Client may open only the control stream,
    // the Server none. Raised after authentication (RB006).
    transport.max_concurrent_bidi_streams(VarInt::from_u32(bidi_streams));
    transport.max_idle_timeout(Some(
        IDLE_TIMEOUT.try_into().expect("idle timeout in range"),
    ));
    // §6.1: no unreliable datagrams.
    transport.datagram_receive_buffer_size(None);
    transport
}

fn endpoint(addr: SocketAddr, server: Option<quinn::ServerConfig>) -> Result<Endpoint, Error> {
    let socket = bind(addr).map_err(|source| Error::Bind { addr, source })?;
    endpoint_on(addr, server, socket)
}
fn endpoint_on(
    addr: SocketAddr,
    server: Option<quinn::ServerConfig>,
    socket: UdpSocket,
) -> Result<Endpoint, Error> {
    let error = |source| Error::Bind { addr, source };
    let mut config = EndpointConfig::default();
    config.supported_versions(vec![QUIC_V1]);
    Endpoint::new(config, server, socket, Arc::new(quinn::TokioRuntime)).map_err(error)
}

/// UDP socket on `addr`. An unspecified IPv6 address is dual-stack explicitly, so it
/// does not depend on the system default (Linux `net.ipv6.bindv6only`, Windows).
fn bind(addr: SocketAddr) -> io::Result<UdpSocket> {
    bind_udp(addr, false)
}

pub(crate) fn bind_udp(addr: SocketAddr, _exclusive: bool) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    #[cfg(windows)]
    if _exclusive {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            SO_EXCLUSIVEADDRUSE, SOL_SOCKET, WSAGetLastError, setsockopt,
        };
        let enabled = 1i32.to_ne_bytes();
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as _,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                enabled.as_ptr(),
                enabled.len() as i32,
            )
        } != 0
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
    }
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::PublicKey;
    use crate::tls::Expected;
    use quinn::crypto::rustls::HandshakeData;
    use std::future::Future;

    fn trusting(key: PublicKey) -> Arc<ServerKeyCheck> {
        ServerKeyCheck::new(Expected {
            stored: Some(key),
            fingerprint: None,
        })
    }

    /// Connects from a new Client Endpoint to a Server expected to hold `key`.
    async fn connect_to(addr: SocketAddr, name: &str, key: PublicKey) -> Result<Connection, Error> {
        connect(&client(addr)?, addr, name, trusting(key), false).await
    }

    /// Runs `test` with a Server Endpoint on `addr` and its public key.
    fn with_server<F: Future<Output = ()>>(
        addr: &str,
        test: impl FnOnce(Endpoint, PublicKey) -> F,
    ) {
        runtime().unwrap().block_on(async {
            let key = ServerKey::generate();
            let server = listen(addr.parse().unwrap(), &key).unwrap();
            test(server, key.public_key()).await;
        });
    }

    async fn accept_one(server: &Endpoint) -> Result<Connection, Error> {
        accept(server.accept().await.unwrap()).await
    }

    fn port(server: &Endpoint) -> u16 {
        server.local_addr().unwrap().port()
    }

    fn handshake(connection: &Connection) -> Box<HandshakeData> {
        connection.handshake_data().unwrap().downcast().unwrap()
    }

    /// Whether `future` is still pending after a short time.
    async fn blocks<F: Future>(future: F) -> bool {
        tokio::time::timeout(Duration::from_millis(200), future)
            .await
            .is_err()
    }

    #[test]
    fn route_source_names_the_sending_address() {
        let server = SocketAddr::from(([127, 0, 0, 1], 843));
        assert_eq!(
            route_source(server).unwrap(),
            IpAddr::from(Ipv4Addr::LOCALHOST)
        );
    }

    #[test]
    fn connection_and_stream_limits() {
        with_server("127.0.0.1:0", |server, key| async move {
            let addr = SocketAddr::from(([127, 0, 0, 1], port(&server)));
            let (client, accepted) =
                tokio::join!(connect_to(addr, "localhost", key), accept_one(&server));
            let (client, accepted) = (client.unwrap(), accepted.unwrap());

            assert_eq!(handshake(&client).protocol.as_deref(), Some(tls::ALPN));
            assert_eq!(
                handshake(&accepted).server_name.as_deref(),
                Some("localhost")
            );
            assert_eq!(client.max_datagram_size(), None);
            assert_eq!(accepted.max_datagram_size(), None);

            // §8.2: one bidirectional stream for the Client, none for the Server, no uni.
            let (mut send, _recv) = client.open_bi().await.unwrap();
            send.write_all(b"x").await.unwrap();
            assert!(blocks(client.open_bi()).await);
            assert!(blocks(client.open_uni()).await);
            assert!(blocks(accepted.open_bi()).await);
            assert!(blocks(accepted.open_uni()).await);

            client.close(VarInt::from_u32(0), b"");
            assert!(matches!(
                accepted.closed().await,
                quinn::ConnectionError::ApplicationClosed(_)
            ));
        });
    }

    #[test]
    fn ip_address_is_not_sent_as_sni() {
        with_server("127.0.0.1:0", |server, key| async move {
            let addr = SocketAddr::from(([127, 0, 0, 1], port(&server)));
            let (_client, accepted) =
                tokio::join!(connect_to(addr, "127.0.0.1", key), accept_one(&server));
            assert_eq!(handshake(&accepted.unwrap()).server_name, None);
        });
    }

    #[test]
    fn dual_stack() {
        with_server("[::]:0", |server, key| async move {
            let addr = SocketAddr::from(([127, 0, 0, 1], port(&server)));
            let (client, accepted) =
                tokio::join!(connect_to(addr, "127.0.0.1", key), accept_one(&server));
            client.unwrap();
            accepted.unwrap();
        });
    }

    #[test]
    fn wrong_key_is_rejected() {
        with_server("127.0.0.1:0", |server, _key| async move {
            let addr = SocketAddr::from(([127, 0, 0, 1], port(&server)));
            let other = ServerKey::generate().public_key();
            let (client, accepted) =
                tokio::join!(connect_to(addr, "localhost", other), accept_one(&server));
            assert!(matches!(client, Err(Error::Connection(_))));
            assert!(accepted.is_err());
        });
    }

    #[test]
    fn peer_reason_is_escaped() {
        with_server("127.0.0.1:0", |server, key| async move {
            let addr = SocketAddr::from(([127, 0, 0, 1], port(&server)));
            let (client, accepted) =
                tokio::join!(connect_to(addr, "localhost", key), accept_one(&server));
            accepted
                .unwrap()
                .close(VarInt::from_u32(7), b"\x1b]52;c;evil\x07\nstpt: fake");
            let text = Error::Connection(client.unwrap().closed().await).to_string();
            assert_eq!(
                text,
                r#"closed by the peer: CHANNEL_REJECTED, reason "\u{1b}]52;c;evil\u{7}\nstpt: fake""#
            );
        });
    }

    #[test]
    fn client_without_alpn_is_rejected() {
        with_server("127.0.0.1:0", |server, key| async move {
            let addr = SocketAddr::from(([127, 0, 0, 1], port(&server)));
            let mut tls = tls::client_config(trusting(key), false);
            tls.alpn_protocols.clear();
            let endpoint = client(addr).unwrap();
            let (client, accepted) = tokio::join!(
                connect_tls(&endpoint, addr, "localhost", tls),
                accept_one(&server)
            );
            assert!(client.is_err(), "{client:?}");
            assert!(accepted.is_err(), "{accepted:?}");
        });
    }
}
