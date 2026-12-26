// Loopback only. Keep the relay outside Quinn to observe stateless output too.
use crate::{
    identity::{PublicKey, ServerKey},
    quic::{
        Error, IDLE_TIMEOUT, NO_ERROR, client, connect_tls, listen_profile, server_crypto,
        tests::{accept_one, handshake},
    },
    tls::{self, Expected, ServerKeyCheck, TransportProfile},
};
use TransportProfile::{Baseline, Enhanced};
use quinn::Endpoint;
use rustls::crypto::aws_lc_rs::{cipher_suite::*, kx_group::X25519};
use std::io::BufRead;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::UdpSocket as Relay,
    time::{sleep, timeout},
};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Case {
    Unsupported,
    Reordered,
    Classical,
    OtherGroup,
    MissingShare,
    Signature,
    PeerClose,
    NoAlpn,
    WrongAlpn,
    NoAlpnNoShare,
    WrongAlpnNoShare,
    Aes,
    ChaCha,
    Aes128,
}
use Case::*;

fn offer(
    profile: TransportProfile,
    key: &PublicKey,
    case: Case,
) -> (rustls::ClientConfig, Arc<ServerKeyCheck>) {
    let other = if profile == Baseline {
        Enhanced
    } else {
        Baseline
    };
    let mut provider = profile.provider();
    let p = Arc::make_mut(&mut provider);
    let mut check = ServerKeyCheck::for_profile(
        Expected {
            stored: Some(key.clone()),
            fingerprint: None,
        },
        profile,
    );
    match case {
        Classical => p.kx_groups = vec![X25519],
        OtherGroup => p.kx_groups = other.provider().kx_groups.clone(),
        MissingShare | NoAlpnNoShare | WrongAlpnNoShare => {
            p.kx_groups.insert(0, other.provider().kx_groups[0])
        }
        Signature => Arc::get_mut(&mut check).unwrap().scheme = other.algorithm().scheme(),
        Aes => p
            .cipher_suites
            .sort_by_key(|s| s.suite() != TLS13_AES_256_GCM_SHA384.suite()),
        ChaCha => p
            .cipher_suites
            .sort_by_key(|s| s.suite() != TLS13_CHACHA20_POLY1305_SHA256.suite()),
        Aes128 => p
            .cipher_suites
            .sort_by_key(|s| s.suite() != TLS13_AES_128_GCM_SHA256.suite()),
        _ => {}
    }
    let mut cfg = tls::client_config_with(provider, check.clone());
    match case {
        NoAlpn | NoAlpnNoShare => cfg.alpn_protocols.clear(),
        WrongAlpn | WrongAlpnNoShare => cfg.alpn_protocols = vec![b"other".to_vec()],
        Reordered => cfg.alpn_protocols.extend((0..10).map(|i| vec![i; 240])),
        _ => {}
    }
    (cfg, check)
}

// Long-header CIDs precede the protected packet number.
fn ids(packet: &[u8]) -> (&[u8], &[u8]) {
    assert_ne!(packet[0] & 128, 0);
    let n = packet[5] as usize;
    let m = packet[6 + n] as usize;
    (&packet[6..6 + n], &packet[7 + n..7 + n + m])
}

// A transport close from the peer is distinct from a local TLS alert.
// Send it as packet 1 after the first fragment of the test ClientHello.
fn peer_close(first: &[u8]) -> Vec<u8> {
    let (dcid, scid) = ids(first);
    let keys = TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
        .quic_suite()
        .unwrap()
        .keys(dcid, rustls::Side::Client, rustls::quic::Version::V1)
        .local;
    let mut h = first[..7 + dcid.len() + scid.len()].to_vec();
    h[0] = 0xc3;
    h.push(0);
    let n = 1200 - h.len() - 2;
    h.extend_from_slice(&(0x4000 | n as u16).to_be_bytes());
    let offset = h.len();
    h.extend_from_slice(&1u32.to_be_bytes());
    let mut data = vec![0x1c, 0x41, 0x78, 0, 0];
    data.resize(n - 4 - keys.packet.tag_len(), 0);
    let tag = keys.packet.encrypt_in_place(1, &h, &mut data).unwrap();
    data.extend_from_slice(tag.as_ref());
    let (prefix, pn) = h.split_at_mut(offset);
    keys.header
        .encrypt_in_place(&data[..keys.header.sample_len()], &mut prefix[0], pn)
        .unwrap();
    h.extend(data);
    h
}

fn unsupported() -> Vec<u8> {
    let mut packet = vec![0; 1200];
    packet[..6].copy_from_slice(&[0xc0, 10, 10, 10, 10, 8]);
    packet[14] = 8;
    packet[15..23].fill(42);
    packet
}

// Keep later fragments in flight while withholding the second one.
async fn gap(relay: &Relay, from: SocketAddr, addr: SocketAddr) -> usize {
    let mut b = [0; 65535];
    let mut sent = 0;
    let stop = sleep(Duration::from_millis(100));
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => return sent,
            event = relay.recv_from(&mut b) => {
                let (n, src) = event.unwrap();
                assert_eq!(src, from, "premature {n}-byte response");
                relay.send_to(&b[..n], addr).await.unwrap();
                sent += 1;
            }
        }
    }
}

// close() only queues the final flight. Keep forwarding the successful
// client's datagrams so the next case does not inherit its pre-auth slot.
async fn drain_close(relay: &Relay, from: SocketAddr, addr: SocketAddr) {
    let mut packet = [0; 65535];
    let drain = async {
        loop {
            let (n, src) = relay.recv_from(&mut packet).await.unwrap();
            if src == from {
                relay.send_to(&packet[..n], addr).await.unwrap();
            }
        }
    };
    let _ = timeout(Duration::from_millis(200), drain).await;
}

async fn run(addr: SocketAddr, key: &PublicKey, profile: TransportProfile, case: Case) {
    let relay = Relay::bind("127.0.0.1:0").await.unwrap();
    let target = relay.local_addr().unwrap();
    let ep = client(target).unwrap();
    let (cfg, check) = offer(profile, key, case);
    let _keep_port = ep.clone();
    let attempt = tokio::spawn(async move { connect_tls(&ep, target, "localhost", cfg).await });
    let mut b = [0; 65535];
    let (n, from) = relay.recv_from(&mut b).await.unwrap();
    if case == Unsupported {
        b[..n].copy_from_slice(&unsupported());
    }
    let (dcid, scid) = ids(&b[..n]);
    let client_id = scid.to_vec();
    println!("{profile:?} {case:?} C>S first={n} dcid={dcid:02x?} scid={scid:02x?}");

    relay.send_to(&b[..n], addr).await.unwrap();
    let mut sent = 1;
    let mut received = 0;
    if case == PeerClose {
        relay.send_to(&peer_close(&b[..n]), addr).await.unwrap();
        sent += 1;
    }
    if case == Reordered {
        relay.send_to(&b[..n], addr).await.unwrap();
        let (n2, src) = relay.recv_from(&mut b).await.unwrap();
        assert_eq!(src, from);
        let held = b[..n2].to_vec();
        let (n3, src) = relay.recv_from(&mut b).await.unwrap();
        assert_eq!(src, from);
        relay.send_to(&b[..n3], addr).await.unwrap();
        sent += gap(&relay, from, addr).await;
        relay.send_to(&held, addr).await.unwrap();
        sent += 3;
    }
    let silent = !matches!(case, NoAlpn | WrongAlpn | Aes | ChaCha | Aes128 | Reordered);
    let observation = sleep(Duration::from_millis(450));
    tokio::pin!(observation);
    let mut attempt = attempt;
    loop {
        tokio::select! {
            _ = &mut observation, if silent => {
                assert!(!attempt.is_finished());
                attempt.abort();
                let _ = attempt.await;
                assert!(check.outcome().is_none());
                break;
            }
            result = &mut attempt => {
                let result = result.unwrap();
                assert!(!silent, "unexpected result {result:?}");
                if matches!(case, NoAlpn | WrongAlpn) {
                    let Err(Error::Connection(quinn::ConnectionError::ConnectionClosed(close))) = result else {
                        panic!("{result:?}");
                    };
                    assert_eq!(u64::from(close.error_code), 0x178);
                    assert!(check.outcome().is_none());
                } else {
                    let c = result.unwrap();
                    assert_eq!(handshake(&c).protocol.as_deref(), Some(tls::ALPN));
                    c.close(NO_ERROR, b"");
                    drain_close(&relay, from, addr).await;
                }
                assert!(received > 0);
                break;
            }
            event = relay.recv_from(&mut b) => {
                let (n, src) = event.unwrap();
                if src == addr {
                    assert!(!silent, "unexpected server datagram for {case:?}");
                    if received == 0 {
                        assert_eq!(ids(&b[..n]).0, client_id);
                    }
                    received += 1;
                    relay.send_to(&b[..n], from).await.unwrap();
                } else {
                    assert_eq!(src, from);
                    if !matches!(case, Unsupported | PeerClose) {
                        relay.send_to(&b[..n], addr).await.unwrap();
                        sent += 1;
                    }
                }
            }
        }
    }
    println!("{case:?} C>S={sent} S>C={received}");
    if silent {
        // A fresh Client on the very same relay socket must succeed.
        let ep = client(target).unwrap();
        let (cfg, _) = offer(profile, key, Aes);
        let control = connect_tls(&ep, target, "localhost", cfg);
        tokio::pin!(control);
        let mut source = None;
        let mut counts = [0usize; 2];
        loop {
            tokio::select! {
                result = &mut control => {
                    let c = result.unwrap();
                    assert_eq!(handshake(&c).protocol.as_deref(), Some(tls::ALPN));
                    c.close(NO_ERROR, b"");
                    drain_close(&relay, source.unwrap(), addr).await;
                    assert!(counts.iter().all(|n| *n > 0));
                    println!("{case:?} control C>S={} S>C={}", counts[0], counts[1]);
                    break;
                }
                event = relay.recv_from(&mut b) => {
                    let (n, src) = event.unwrap();
                    if src == addr {
                        counts[1] += 1;
                        relay.send_to(&b[..n], source.expect("response before control")).await.unwrap();
                    } else if src != from {
                        source = Some(src);
                        counts[0] += 1;
                        relay.send_to(&b[..n], addr).await.unwrap();
                    }
                }
            }
        }
    }
}

// Verify that Quinn actually decodes the peer close, even though no reply
// is visible to the relay. The next accepted Connection is the control.
#[tokio::test]
async fn peer_close_origin() {
    for profile in [Baseline, Enhanced] {
        let key = ServerKey::generate_for(profile.algorithm());
        let server = listen_profile("127.0.0.1:0".parse().unwrap(), &key, profile).unwrap();
        let addr = server.local_addr().unwrap();
        let public = key.public_key();
        let _control = timeout(Duration::from_secs(8), async {
            tokio::join!(run(addr, &public, profile, PeerClose), async {
                let result = accept_one(&server).await;
                let Err(Error::Connection(quinn::ConnectionError::ConnectionClosed(close))) =
                    result
                else {
                    panic!("{result:?}");
                };
                assert_eq!(u64::from(close.error_code), 0x178);
                server.accept().await.unwrap().accept().unwrap()
            })
        })
        .await
        .unwrap();
    }
}

mod cleanup {
    include!("rl010_test.rs");
}

struct Process {
    samples: std::sync::mpsc::Receiver<String>,
    child: std::process::Child,
    root: std::path::PathBuf,
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn start(
    profile: TransportProfile,
    separate: bool,
    account: &str,
    user: &crate::auth::UserKey,
) -> (Process, SocketAddr, PublicKey) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "stpt-rl008-{}-{profile:?}-{separate}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&root).unwrap();
    #[cfg(windows)]
    crate::windows_security::make_private(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = root.join("key");
    let keys = root.join("authorized_keys");
    let config = root.join("server.toml");
    let (key, _) = ServerKey::load_or_create(&path, profile.algorithm()).unwrap();
    crate::authorized::test_support::keys_file(
        &keys,
        account,
        &format!("{} test\n", user.public_key().to_base64()),
    );
    let name = if profile == Baseline {
        "baseline"
    } else {
        "enhanced"
    };
    std::fs::write(&config,format!("identity_key={path:?}\nauthorized_keys={keys:?}\ntransport_profile='{name}'\nrestartable_transport={separate}\n")).unwrap();
    launch_server(root, config, key.public_key())
}

fn launch_server(
    root: std::path::PathBuf,
    config: std::path::PathBuf,
    key: PublicKey,
) -> (Process, SocketAddr, PublicKey) {
    let mut cmd = std::process::Command::new(
        std::env::var_os("STPT_RL008_BIN").expect("path to the built stpt binary"),
    );
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let child = cmd
        .args(["server", "--listen", "127.0.0.1:0", "--config"])
        .arg(config)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let (report, samples) = std::sync::mpsc::channel();
    let mut process = Process {
        child,
        root,
        samples,
    };
    let mut lines = std::io::BufReader::new(process.child.stderr.take().unwrap())
        .lines()
        .map_while(Result::ok);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in lines.by_ref() {
            if line.contains("listening") {
                let _ = tx.send(line);
                break;
            }
            eprintln!("{line}");
        }
        for line in lines {
            if line.starts_with("RL010 ") {
                let _ = report.send(line);
            }
        }
    });
    let line = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("server startup");
    let addr = format!("127.0.0.1:{}", line.rsplit(':').next().unwrap())
        .parse()
        .unwrap();
    (process, addr, key)
}

async fn bridge_check(
    addr: SocketAddr,
    key: &PublicKey,
    profile: TransportProfile,
    user: &crate::auth::UserKey,
    account: &str,
) {
    use crate::auth::pl006;
    let ep = client(addr).unwrap();
    let (cfg, _) = offer(profile, key, Aes);
    let conn = connect_tls(&ep, addr, "localhost", cfg).await.unwrap();
    let (mut s, _r) = pl006::client_version(&conn, user, account, crate::hello::WIRE_VERSION).await;
    // Successful proof requires the original exporter. A second stream needs
    // post-authentication credit from the supervisor.
    let _extra = conn.open_bi().await.unwrap();
    pl006::send(&mut s, 29, vec![]).await;
    assert!(
        matches!(conn.closed().await,quinn::ConnectionError::ApplicationClosed(c) if c.error_code.into_inner()==1)
    );
}

#[tokio::test]
#[ignore = "requires STPT_RL008_BIN and an OS Account"]
async fn public_servers() {
    server_matrix(false).await;
}

#[tokio::test]
#[ignore = "requires STPT_RL008_BIN and an OS Account"]
async fn rl009_isolation() {
    server_matrix(true).await;
}

async fn server_matrix(isolation: bool) {
    let account = test_account();
    let user = crate::auth::UserKey::generate();
    for profile in [Baseline, Enhanced] {
        for separate in [false, true] {
            println!("profile={profile:?} separate={separate}");
            let (_process, addr, key) = start(profile, separate, &account, &user);
            if isolation {
                for held in [0, 1] {
                    for reject in [false, true] {
                        timeout(
                            Duration::from_secs(8),
                            isolate(addr, &key, profile, held, reject),
                        )
                        .await
                        .expect("RL009 relay deadline");
                    }
                }
                continue;
            }
            for case in [
                Unsupported,
                Reordered,
                Classical,
                OtherGroup,
                MissingShare,
                Signature,
                PeerClose,
                NoAlpn,
                WrongAlpn,
                NoAlpnNoShare,
                WrongAlpnNoShare,
                Aes,
                ChaCha,
                Aes128,
            ] {
                timeout(Duration::from_secs(8), run(addr, &key, profile, case))
                    .await
                    .expect("relay deadline");
            }
            timeout(
                Duration::from_secs(12),
                bridge_check(addr, &key, profile, &user, &account),
            )
            .await
            .expect("authenticated credit and close");
        }
    }
}

#[tokio::test]
async fn ordinary_quinn() {
    for profile in [Baseline, Enhanced] {
        let key = ServerKey::generate_for(profile.algorithm());
        let crypto = server_crypto(tls::server_config_with(profile.provider(), &key));
        let server = Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let relay = Relay::bind("127.0.0.1:0").await.unwrap();
        let packet = unsupported();
        relay.send_to(&packet, addr).await.unwrap();
        let mut b = [0; 2000];
        let (n, src) = timeout(Duration::from_secs(2), relay.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src, addr);
        assert_eq!(&b[1..5], &[0; 4]);
        assert_eq!(ids(&b[..n]), (&packet[15..23], &packet[6..14]));
        assert!(b[23..n].chunks_exact(4).any(|v| v == 1u32.to_be_bytes()));
        println!("ordinary {profile:?} VN v1");
        for case in [
            Aes,
            ChaCha,
            NoAlpn,
            WrongAlpn,
            Classical,
            OtherGroup,
            Signature,
            Aes128,
            MissingShare,
            NoAlpnNoShare,
            WrongAlpnNoShare,
            Reordered,
        ] {
            let (cfg, _) = offer(profile, &key.public_key(), case);
            let ep = client(addr).unwrap();
            let (c, s) = timeout(Duration::from_secs(5), async {
                tokio::join!(
                    connect_tls(&ep, addr, "localhost", cfg),
                    accept_one(&server)
                )
            })
            .await
            .unwrap();
            let success = matches!(case, Aes | ChaCha | Aes128 | MissingShare | Reordered);
            assert_eq!(c.is_ok(), success);
            assert_eq!(s.is_ok(), success);
            if success {
                println!("ordinary {profile:?} {case:?} success");
            } else {
                let Err(Error::Connection(quinn::ConnectionError::TransportError(local))) = s
                else {
                    panic!("{s:?}")
                };
                let Err(Error::Connection(quinn::ConnectionError::ConnectionClosed(peer))) = c
                else {
                    panic!("{c:?}")
                };
                assert_eq!(local.code, peer.error_code);
                println!(
                    "ordinary {profile:?} {case:?} error={:#x}",
                    u64::from(local.code)
                );
                if matches!(case, NoAlpn | WrongAlpn) {
                    assert_eq!(u64::from(local.code), 0x178);
                }
            }
        }
    }
}

// One Quinn endpoint and one relay socket for both attempts. Forward just
// the first Initial of each before allowing either ClientHello to complete.
async fn isolate(
    addr: SocketAddr,
    key: &PublicKey,
    profile: TransportProfile,
    held: usize,
    reject: bool,
) {
    let relay = Relay::bind("127.0.0.1:0").await.unwrap();
    let target = relay.local_addr().unwrap();
    let endpoint = client(target).unwrap();
    let active = 1 - held;
    let launch = |i| {
        let case = if i == active && reject {
            WrongAlpn
        } else {
            Aes
        };
        let (mut cfg, check) = offer(profile, key, case);
        // Force fragmentation even when the profile would fit in one Initial.
        cfg.alpn_protocols.extend((0..10).map(|j| vec![j; 240]));
        let ep = endpoint.clone();
        let task = tokio::spawn(async move { connect_tls(&ep, target, "localhost", cfg).await });
        (task, check)
    };
    let mut b = [0; 65535];
    let first = launch(0);
    let (n, from) = relay.recv_from(&mut b).await.unwrap();
    let (d, s) = ids(&b[..n]);
    let first_ids = (d.to_vec(), s.to_vec());
    relay.send_to(&b[..n], addr).await.unwrap();
    let second = launch(1);
    let mut pending = Vec::new();
    let second_ids = loop {
        let (n, src) = relay.recv_from(&mut b).await.unwrap();
        assert_eq!(src, from, "reply to incomplete ClientHello");
        let (d, s) = ids(&b[..n]);
        if s != first_ids.1 {
            relay.send_to(&b[..n], addr).await.unwrap();
            break (d.to_vec(), s.to_vec());
        }
        pending.push(b[..n].to_vec());
    };
    assert_ne!(first_ids.0, second_ids.0);
    let cids = [first_ids.1, second_ids.1];
    let len = cids[0].len();
    assert!(len > 0 && cids[1].len() == len);
    println!("held={held} reject={reject} client IDs={cids:02x?}");
    let [(mut live, live_check), (mut blocked, blocked_check)] = if active == 0 {
        [first, second]
    } else {
        [second, first]
    };
    let mut sent = 2usize;
    let mut received = [0usize; 2];
    let mut rotated = 0usize;
    if active == 0 {
        for packet in pending.drain(..) {
            relay.send_to(&packet, addr).await.unwrap();
            sent += 1;
        }
    }
    let mut done = false;
    let mut released = false;
    let mut keep_alive = None;
    let quiet = sleep(Duration::from_secs(8));
    tokio::pin!(quiet);
    loop {
        tokio::select! {
            result = &mut live, if !done => {
                let result = result.unwrap();
                if reject {
                    assert!(matches!(result, Err(Error::Connection(quinn::ConnectionError::ConnectionClosed(c))) if u64::from(c.error_code)==0x178));
                    assert!(live_check.outcome().is_none());
                } else {
                    let conn = result.unwrap();
                    assert_eq!(handshake(&conn).protocol.as_deref(), Some(tls::ALPN));
                    keep_alive = Some(conn);
                }
                assert!(received[active] > 0);
                done = true;
                quiet.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(150));
            }
            _ = &mut quiet, if done && !released => {
                assert!(!pending.is_empty());
                assert!(blocked_check.outcome().is_none());
                println!("before release C>S={sent} S>C={received:?} rotated={rotated}");
                for packet in pending.drain(..) {
                    relay.send_to(&packet, addr).await.unwrap();
                    sent += 1;
                }
                released = true;
            }
            result = &mut blocked => {
                assert!(released && received[held] > 0);
                let conn = result.unwrap().unwrap();
                assert_eq!(handshake(&conn).protocol.as_deref(), Some(tls::ALPN));
                println!("completed C>S={sent} S>C={received:?} rotated={rotated}");
                conn.close(NO_ERROR, b"");
                if let Some(active) = keep_alive {
                    active.close(NO_ERROR, b"");
                }
                drain_close(&relay, from, addr).await;
                break;
            }
            event = relay.recv_from(&mut b) => {
                let (n, src) = event.unwrap();
                let packet = &b[..n];
                if src == addr {
                    let dcid = if packet[0] & 128 != 0 { ids(packet).0 } else { &packet[1..1+len] };
                    if let Some(i) = cids.iter().position(|id| id == dcid) {
                        assert!(released || i == active, "early output to held ID {dcid:02x?}");
                        received[i] += 1;
                    } else {
                        // Quinn switches IDs on NEW_CONNECTION_ID. A partial
                        // ClientHello cannot supply one. Keep 1-RTT traffic
                        // separate from the evidence for both Initial IDs.
                        assert_eq!(packet[0] & 128, 0, "unknown long-header ID {dcid:02x?}");
                        assert!(released || (!reject && received[active] > 0));
                        rotated += 1;
                    }
                    relay.send_to(packet, from).await.unwrap();
                } else {
                    assert_eq!(src, from);
                    // Until release the held attempt can send only Initials.
                    let held_initial = packet[0] & 128 != 0 && ids(packet).1 == cids[held];
                    if !released && held_initial {
                        pending.push(packet.to_vec());
                    } else {
                        relay.send_to(packet, addr).await.unwrap();
                        sent += 1;
                    }
                }
            }
        }
    }
}

fn test_account() -> String {
    #[cfg(windows)]
    let account = crate::process::Account::current_name().unwrap();
    #[cfg(unix)]
    let account = nix::unistd::User::from_uid(nix::unistd::geteuid())
        .unwrap()
        .unwrap()
        .name;
    account
}
