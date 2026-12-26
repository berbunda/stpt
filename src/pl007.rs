// Included in quic::tests. QUIC needs AES-128-GCM in every offer. Vary the first choice.
fn pl007_config(
    profile: TransportProfile,
    key: &ServerKey,
    suite: rustls::SupportedCipherSuite,
) -> rustls::ClientConfig {
    let mut provider = profile.provider();
    Arc::make_mut(&mut provider)
        .cipher_suites
        .sort_by_key(|s| s.suite() != suite.suite());
    tls::client_config_with(
        provider,
        ServerKeyCheck::for_profile(
            Expected {
                stored: Some(key.public_key()),
                fingerprint: None,
            },
            profile,
        ),
    )
}

#[tokio::test]
async fn pl007_alpn_close() {
    use rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384;
    for profile in [TransportProfile::Baseline, TransportProfile::Enhanced] {
        for protocols in [vec![], vec![b"other".to_vec()]] {
            let key = ServerKey::generate_for(profile.algorithm());
            let server = listen_profile("127.0.0.1:0".parse().unwrap(), &key, profile).unwrap();
            let addr = server.local_addr().unwrap();
            let mut config = pl007_config(profile, &key, TLS13_AES_256_GCM_SHA384);
            config.alpn_protocols = protocols;
            let endpoint = client(addr).unwrap();
            let (outgoing, incoming) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(
                    connect_tls(&endpoint, addr, "localhost", config),
                    accept_one(&server)
                )
            })
            .await
            .expect("admitted ALPN failure must reach the Client");
            assert!(
                matches!(&incoming, Err(Error::Connection(quinn::ConnectionError::TransportError(e))) if u64::from(e.code)==0x178),
                "{incoming:?}"
            );
            assert!(
                matches!(&outgoing, Err(Error::Connection(quinn::ConnectionError::ConnectionClosed(e))) if u64::from(e.error_code)==0x178),
                "{outgoing:?}"
            );
        }
    }
}

#[tokio::test]
async fn pl007_flights() {
    use rustls::crypto::aws_lc_rs::cipher_suite::*;
    for profile in [TransportProfile::Baseline, TransportProfile::Enhanced] {
        for suite in [
            TLS13_AES_256_GCM_SHA384,
            TLS13_CHACHA20_POLY1305_SHA256,
            TLS13_AES_128_GCM_SHA256,
        ] {
            let key = ServerKey::generate_for(profile.algorithm());
            let server = listen_profile("127.0.0.1:0".parse().unwrap(), &key, profile).unwrap();
            let addr = server.local_addr().unwrap();
            let endpoint = client(addr).unwrap();
            let config = pl007_config(profile, &key, suite);
            let (outgoing, incoming) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(
                    connect_tls(&endpoint, addr, "localhost", config),
                    accept_one(&server)
                )
            })
            .await
            .unwrap();
            let (c, s) = (outgoing.unwrap(), incoming.unwrap());
            assert_eq!(handshake(&c).protocol.as_deref(), Some(tls::ALPN));
            assert_eq!(handshake(&s).protocol.as_deref(), Some(tls::ALPN));
            assert!(c.stats().udp_tx.datagrams >= 2 && s.stats().udp_tx.datagrams >= 2);

            // Measure plaintext TLS CRYPTO bytes per encryption level. Fixed opaque
            // transport parameters keep measurements independent of CID randomization.
            use rustls::quic::{ClientConnection, ServerConnection, Version};
            let mut client = ClientConnection::new(
                Arc::new(pl007_config(profile, &key, suite)),
                Version::V1,
                "localhost".try_into().unwrap(),
                vec![],
            )
            .unwrap();
            let mut server = ServerConnection::new(
                Arc::new(tls::server_config_with(profile.provider(), &key)),
                Version::V1,
                vec![],
            )
            .unwrap();
            let mut hello = vec![];
            client.write_hs(&mut hello);
            server
                .read_hs_in_space(&hello, rustls::quic::Space::Initial)
                .unwrap();
            let mut initial = vec![];
            assert!(server.write_hs(&mut initial).is_some());
            client
                .read_hs_in_space(&initial, rustls::quic::Space::Initial)
                .unwrap();
            let mut flight = vec![];
            assert!(server.write_hs(&mut flight).is_some());
            client
                .read_hs_in_space(&flight, rustls::quic::Space::Handshake)
                .unwrap();
            let mut finished = vec![];
            client.write_hs(&mut finished);
            server
                .read_hs_in_space(&finished, rustls::quic::Space::Handshake)
                .unwrap();
            assert!(!server.is_handshaking() && !client.is_handshaking());
            assert_eq!(
                client.negotiated_cipher_suite().unwrap().suite(),
                suite.suite()
            );
            let lengths = [hello.len(), initial.len(), flight.len(), finished.len()];
            // A regression budget for this raw-key fixture, not a limit on
            // the total TLS transcript or on ordered certificate delivery.
            assert!(lengths.iter().all(|n| (1..=16 * 1024).contains(n)));
            println!("{profile:?} {:?} TLS lengths {lengths:?}", suite.suite());
        }
    }
}

// Delay all but the first datagram and replay that first fragment. The same
// socket must observe a successful handshake once the remaining bytes arrive.
#[tokio::test]
async fn pl007_partial_initial() {
    use tokio::{net::UdpSocket, time::timeout};
    for profile in [TransportProfile::Baseline, TransportProfile::Enhanced] {
        timeout(Duration::from_secs(8), async {
            let key = ServerKey::generate_for(profile.algorithm());
            let server = listen_profile("127.0.0.1:0".parse().unwrap(), &key, profile).unwrap();
            let addr = server.local_addr().unwrap();
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = relay.local_addr().unwrap();
            let endpoint = client(target).unwrap();
            let check = ServerKeyCheck::for_profile(
                Expected {
                    stored: Some(key.public_key()),
                    fingerprint: None,
                },
                profile,
            );
            let handshake = async {
                let (a, b) = tokio::join!(
                    connect_profile(&endpoint, target, "localhost", check, profile),
                    accept_one(&server)
                );
                (a.unwrap(), b.unwrap())
            };
            let proxy = async {
                let mut buf = vec![0; 65535];
                let (n, source) = relay.recv_from(&mut buf).await.unwrap();
                assert_ne!(source, addr);
                for _ in 0..2 {
                    relay.send_to(&buf[..n], addr).await.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                let mut pending = Vec::new();
                while let Ok((n, from)) = relay.try_recv_from(&mut buf) {
                    assert_eq!(from, source, "premature Server response");
                    pending.push(buf[..n].to_vec());
                }
                assert!(!pending.is_empty());
                let total = n + pending.iter().map(Vec::len).sum::<usize>();
                println!("{profile:?} before releasing remaining Initials: {} datagrams, {total} UDP payload bytes",pending.len()+1);
                for data in pending {
                    relay.send_to(&data, addr).await.unwrap();
                }
                loop {
                    let (n, from) = relay.recv_from(&mut buf).await.unwrap();
                    let dest = if from == addr {
                        source
                    } else {
                        assert_eq!(from, source);
                        addr
                    };
                    relay.send_to(&buf[..n], dest).await.unwrap();
                }
            };
            tokio::select! { _=proxy=>unreachable!(), _=handshake=>{} }
        })
        .await
        .unwrap();
    }
}
