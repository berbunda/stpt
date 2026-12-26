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
use crate::tls::{self, ServerKeyCheck, TransportProfile};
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

pub(crate) fn server_crypto(config: rustls::ServerConfig) -> QuicServerConfig {
    QuicServerConfig::try_from(config).expect("QUIC v1 Initial")
}

pub(crate) fn client_crypto(config: rustls::ClientConfig) -> QuicClientConfig {
    QuicClientConfig::try_from(config).expect("QUIC v1 Initial")
}

#[cfg(test)]
pub fn listen(addr: SocketAddr, key: &ServerKey) -> Result<Endpoint, Error> {
    listen_profile(addr, key, TransportProfile::Baseline)
}

/// Server Endpoint on `addr`; `[::]` also accepts IPv4 (dual-stack). Needs the runtime.
#[cfg(any(test, not(target_os = "linux")))]
pub fn listen_profile(
    addr: SocketAddr,
    key: &ServerKey,
    profile: TransportProfile,
) -> Result<Endpoint, Error> {
    listen_on(
        addr,
        bind(addr).map_err(|source| Error::Bind { addr, source })?,
        key,
        profile,
    )
}

pub(crate) fn listen_on(
    addr: SocketAddr,
    socket: UdpSocket,
    key: &ServerKey,
    profile: TransportProfile,
) -> Result<Endpoint, Error> {
    if key.public_key().server_algorithm() != Some(profile.algorithm()) {
        return Err(Error::Runtime(io::Error::other(
            "Server key conflicts with transport_profile",
        )));
    }
    let tls = server_crypto(tls::server_config_with(profile.provider(), key));
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(tls));
    config.transport_config(Arc::new(transport(1)));
    // §6.1: a Server MUST NOT disable active migration.
    config.migration(true);
    endpoint_on(addr, Some(config), socket)
}

/// Completes the handshake of an incoming Connection.
pub async fn accept(incoming: Incoming) -> Result<Connection, Error> {
    // Bound elapsed time even if packets keep resetting the QUIC idle timer.
    tokio::time::timeout(IDLE_TIMEOUT, incoming)
        .await
        .unwrap_or(Err(quinn::ConnectionError::TimedOut))
        .map_err(Error::Connection)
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
#[cfg(test)]
pub async fn connect(
    endpoint: &Endpoint,
    addr: SocketAddr,
    server_name: &str,
    check: Arc<ServerKeyCheck>,
) -> Result<Connection, Error> {
    connect_profile(
        endpoint,
        addr,
        server_name,
        check,
        TransportProfile::Baseline,
    )
    .await
}

pub async fn connect_profile(
    endpoint: &Endpoint,
    addr: SocketAddr,
    server_name: &str,
    check: Arc<ServerKeyCheck>,
    profile: TransportProfile,
) -> Result<Connection, Error> {
    connect_tls(
        endpoint,
        addr,
        server_name,
        tls::client_config_with(profile.provider(), check),
    )
    .await
}

pub(crate) async fn connect_tls(
    endpoint: &Endpoint,
    addr: SocketAddr,
    server_name: &str,
    tls: rustls::ClientConfig,
) -> Result<Connection, Error> {
    let tls = client_crypto(tls);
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
    #[cfg(test)]
    if crate::auth::pl006::SHORT_IDLE.try_with(|_| ()).is_ok() {
        transport.max_idle_timeout(Some(Duration::from_secs(3).try_into().unwrap()));
    }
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
    use quinn::Runtime;
    let runtime = Arc::new(quinn::TokioRuntime);
    let mut socket = runtime.wrap_udp_socket(socket).map_err(error)?;
    if server.is_some() {
        socket = Arc::new(ListenerSocket(socket));
    }
    #[cfg(all(feature = "rl010", debug_assertions, not(test)))]
    if server.is_some() {
        return crate::rl010::observe(config, server, socket, "public").map_err(error);
    }
    Endpoint::new_with_abstract_socket(config, server, socket, runtime).map_err(error)
}

/// Public listeners defer every UDP response until rustls accepts a ClientHello.
#[derive(Debug)]
struct ListenerSocket(Arc<dyn quinn::AsyncUdpSocket>);

impl quinn::AsyncUdpSocket for ListenerSocket {
    fn silent_until_client_hello(&self) -> bool {
        true
    }

    // A server name alone can make Quinn expose handshake data during a
    // HelloRetryRequest. ALPN is selected only after rustls accepts the share.
    fn accepts_handshake(&self, data: &dyn std::any::Any) -> bool {
        data.downcast_ref::<quinn::crypto::rustls::HandshakeData>()
            .is_some_and(|hello| hello.protocol.as_deref() == Some(tls::ALPN))
    }

    // In the pinned rustls TLS 1.3 Server, process_common checks ALPN in
    // EncryptedExtensions only after emit_server_hello completes the exchange.
    fn allow_alpn_close(&self) -> bool {
        true
    }

    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.0.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        self.0.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<io::Result<usize>> {
        self.0.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        let segments = self.0.max_receive_segments();
        // quinn-udp 0.5.16 enables GRO on the inherited socket, but probes
        // capacity by binding a second socket. The supervisor's seccomp
        // policy denies that probe. Allow a full Linux UDP_GRO_CNT_MAX batch
        // even when the probe reports one, or the second Initial is truncated.
        #[cfg(target_os = "linux")]
        let segments = segments.max(64);
        segments
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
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
pub(crate) mod tests {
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
        connect(&client(addr)?, addr, name, trusting(key)).await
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

    pub(crate) async fn accept_one(server: &Endpoint) -> Result<Connection, Error> {
        accept(server.accept().await.unwrap()).await
    }

    fn port(server: &Endpoint) -> u16 {
        server.local_addr().unwrap().port()
    }

    pub(crate) fn handshake(connection: &Connection) -> Box<HandshakeData> {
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
    fn classical_client_receives_no_udp_datagram() {
        runtime().unwrap().block_on(async {
            for profile in [TransportProfile::Baseline, TransportProfile::Enhanced] {
                for fragmented in [false, true] {
                    let mut provider = tls::crypto_provider();
                    Arc::make_mut(&mut provider).kx_groups =
                        vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
                    assert_silent(
                        profile,
                        provider,
                        fragmented,
                        false,
                        profile.algorithm().scheme(),
                    )
                    .await;
                }
            }
        });
    }

    #[tokio::test]
    async fn incompatible_hybrid_profiles_are_silent() {
        use TransportProfile::{Baseline, Enhanced};
        for (server, client) in [(Baseline, Enhanced), (Enhanced, Baseline)] {
            assert_silent(
                server,
                client.provider(),
                true,
                false,
                server.algorithm().scheme(),
            )
            .await;
            // Advertise the matching group but send only the other group's share.
            let mut offer = client.provider();
            Arc::make_mut(&mut offer)
                .kx_groups
                .push(server.provider().kx_groups[0]);
            assert_silent(
                server,
                offer.clone(),
                true,
                true,
                server.algorithm().scheme(),
            )
            .await;
            // A simultaneous ALPN mismatch must not bypass admission.
            assert_silent_with_alpn(
                server,
                offer,
                true,
                true,
                server.algorithm().scheme(),
                false,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn incompatible_server_signatures_are_silent() {
        use TransportProfile::{Baseline, Enhanced};
        use rustls::SignatureScheme::{ED25519, ML_DSA_65, ML_DSA_87};
        for (profile, scheme) in [
            (Baseline, ML_DSA_87),
            (Enhanced, ML_DSA_65),
            (Baseline, ED25519),
            (Enhanced, ED25519),
        ] {
            assert_silent(profile, profile.provider(), true, false, scheme).await;
        }
    }

    #[tokio::test]
    async fn enhanced_quic_handshake() {
        let profile = TransportProfile::Enhanced;
        let key = ServerKey::generate_for(profile.algorithm());
        let server = listen_profile("127.0.0.1:0".parse().unwrap(), &key, profile).unwrap();
        let addr = server.local_addr().unwrap();
        let endpoint = client(addr).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let (outgoing, incoming) = tokio::join!(
                connect_profile(
                    &endpoint,
                    addr,
                    "localhost",
                    ServerKeyCheck::for_profile(
                        Expected {
                            stored: Some(key.public_key()),
                            fingerprint: None
                        },
                        profile
                    ),
                    profile
                ),
                accept_one(&server)
            );
            outgoing.unwrap();
            incoming.unwrap();
        })
        .await
        .unwrap();
    }

    async fn assert_silent(
        profile: TransportProfile,
        provider: Arc<rustls::crypto::CryptoProvider>,
        fragmented: bool,
        missing_share: bool,
        scheme: rustls::SignatureScheme,
    ) {
        assert_silent_with_alpn(profile, provider, fragmented, missing_share, scheme, true).await;
    }

    async fn assert_silent_with_alpn(
        profile: TransportProfile,
        provider: Arc<rustls::crypto::CryptoProvider>,
        fragmented: bool,
        missing_share: bool,
        scheme: rustls::SignatureScheme,
        compatible: bool,
    ) {
        use tokio::{net::UdpSocket, time::timeout};
        let key = ServerKey::generate_for(profile.algorithm());
        let server = listen_profile("127.0.0.1:0".parse().unwrap(), &key, profile).unwrap();
        let addr = server.local_addr().unwrap();
        let capture = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = capture.local_addr().unwrap();
        let mut check = trusting(key.public_key());
        Arc::get_mut(&mut check).unwrap().scheme = scheme;
        let mut config = tls::client_config_with(provider, check);
        if !compatible {
            config.alpn_protocols.clear();
        }
        if fragmented {
            // Fill the ALPN list so CRYPTO spans several QUIC Initial datagrams.
            config.alpn_protocols.extend((0..10).map(|i| vec![i; 240]));
        }
        let client = client(target).unwrap();
        let attempt =
            tokio::spawn(async move { connect_tls(&client, target, "localhost", config).await });
        let mut accepting = tokio::spawn({
            let server = server.clone();
            async move { accept_one(&server).await }
        });
        let mut buf = vec![0; 65535];
        let mut forwarded = 0;
        timeout(Duration::from_secs(5), async {
            loop {
                tokio::select! {
                    result = &mut accepting => {
                        assert!(result.unwrap().is_err());
                        break;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(400)), if missing_share && forwarded > 0 => {
                        accepting.abort();
                        break;
                    }
                    packet = capture.recv_from(&mut buf) => {
                        let (len, from) = packet.unwrap();
                        assert_ne!(from, addr, "server sent a UDP datagram");
                        capture.send_to(&buf[..len], addr).await.unwrap();
                        forwarded += 1;
                        if fragmented && forwarded == 1 {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        })
        .await
        .unwrap();
        assert!(forwarded >= if fragmented { 2 } else { 1 });
        attempt.abort();
        // Include responses already queued when the Server reported rejection.
        assert!(
            timeout(Duration::from_millis(300), async {
                loop {
                    if capture.recv_from(&mut buf).await.unwrap().1 == addr {
                        return;
                    }
                }
            })
            .await
            .is_err()
        );
    }

    include!("pl007.rs");
}
