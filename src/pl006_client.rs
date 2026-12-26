#[tokio::test]
async fn pl006_client() {
    use crate::{auth::pl006::*, cbor::Value::*, terminal::Command};
    timeout(
        Duration::from_secs(30),
        crate::hello::TEST_VERSIONS.scope(&[1], async {
            let key = ServerKey::generate();
            let endpoint = SHORT_IDLE
                .scope((), async {
                    quic::listen("127.0.0.1:0".parse().unwrap(), &key).unwrap()
                })
                .await;
            let addr = endpoint.local_addr().unwrap();
            let user = UserKey::generate();
            let public = user.public_key();
            let listener = endpoint.clone();
            let peer = tokio::spawn(async move {
                let sid = Bytes(vec![42; 16]);
                for pass in 0..2 {
                    let conn = quic::accept(listener.accept().await.unwrap())
                        .await
                        .unwrap();
                    let _control = server(&conn, public.as_spki()).await;
                    let (mut s, mut r) = conn.accept_bi().await.unwrap();
                    let open = read(&mut r, 3).await;
                    assert_eq!(field(&open, 0), &Uint(1));
                    if pass == 0 {
                        assert_eq!(field(&open, 1), &Null);
                        assert_eq!(field(&open, 3), &Text("probe".into()));
                    } else {
                        assert_eq!(field(&open, 1), &sid);
                        assert_eq!(field(&open, 9), &Uint(3));
                    }
                    send(
                        &mut s,
                        6,
                        vec![(0, sid.clone()), (1, Uint(pass + 1)), (2, Uint(pass * 3))],
                    )
                    .await;
                    send(
                        &mut s,
                        7,
                        vec![(0, Bytes(if pass == 0 { b"one" } else { b"two" }.to_vec()))],
                    )
                    .await;
                    assert_eq!(field(&read(&mut r, 7).await, 0), &Bytes(b"ack".to_vec()));
                    if pass == 0 {
                        assert!(matches!(
                            conn.closed().await,
                            quinn::ConnectionError::TimedOut
                        ));
                    } else {
                        conn.closed().await;
                    }
                }
            });
            let path = store_path("pl006-core");
            let mut store = TrustStore::load(path.clone()).unwrap();
            let remote = Remote {
                destination: format!("alice@{addr}").parse().unwrap(),
                fingerprint: Some(key.public_key().fingerprint()),
                identity: None,
                require_ml_dsa_65: false,
                user_certificate: None,
                server_ca: None,
                transport_profile: Default::default(),
            };
            let key = LoginKey::Software(user);
            let mut first = login_to_offer(
                &remote,
                addr,
                &mut store,
                &key,
                never_asked,
                (false, false, false, false),
                None,
            )
            .await
            .unwrap();
            let mut channel = first
                .open_terminal(&Open {
                    command: Some(Command::Line("probe".into())),
                    ..Default::default()
                })
                .await
                .unwrap();
            async fn exchange(ch: &mut Channel, expected: &[u8]) {
                let m = wire::read_message(&mut ch.recv, DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(m.kind, wire::TERMINAL_DATA);
                assert_eq!(crate::terminal::data_of(&m).unwrap(), expected);
                wire::write_message(
                    &mut ch.send,
                    &crate::terminal::data(wire::TERMINAL_DATA, b"ack"),
                    DEFAULT_MESSAGE_LIMIT,
                )
                .await
                .unwrap();
            }
            exchange(&mut channel, b"one").await;
            assert!(matches!(
                first.connection.closed().await,
                quinn::ConnectionError::TimedOut
            ));
            let mut login = Login {
                remote: &remote,
                store: &mut store,
                key: &key,
                reattach: Duration::from_secs(5),
                reverse_policy: (0, Duration::ZERO),
                consent: None,
            };
            let (second, mut resumed) = attach_again(
                &mut login,
                &Open {
                    session: Some(channel.attached.session),
                    resume: Some(3),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(resumed.attached.session, channel.attached.session);
            assert_eq!(resumed.attached.attachment, 2);
            assert_eq!(resumed.attached.offset, 3);
            exchange(&mut resumed, b"two").await;
            resumed.send.finish().unwrap();
            resumed.send.stopped().await.unwrap();
            second.close().await;
            peer.await.unwrap();
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn pl006_capabilities() {
    timeout(
        Duration::from_secs(30),
        crate::hello::TEST_VERSIONS.scope(&[1], capability_matrix()),
    )
    .await
    .unwrap();
}
async fn capability_matrix() {
    use crate::{auth::pl006::*, cbor::Value::*};
    let key = ServerKey::generate();
    let endpoint = quic::listen("127.0.0.1:0".parse().unwrap(), &key).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let remote = Remote {
        destination: format!("alice@{addr}").parse().unwrap(),
        fingerprint: Some(key.public_key().fingerprint()),
        identity: None,
        require_ml_dsa_65: false,
        user_certificate: None,
        server_ca: None,
        transport_profile: Default::default(),
    };
    let path = store_path("pl006-caps");
    let mut store = TrustStore::load(path.clone()).unwrap();
    for id in 1..=6 {
        for (offered, selected) in [(true, true), (true, false), (false, false), (false, true)] {
            let listener = endpoint.clone();
            let task = tokio::spawn(async move {
                let conn = quic::accept(listener.accept().await.unwrap())
                    .await
                    .unwrap();
                let (mut s, mut r) = conn.accept_bi().await.unwrap();
                let offer = read(&mut r, 1).await;
                assert!(field(&offer, 0).as_array().unwrap().contains(&Uint(1)));
                let caps = field(&offer, 1).as_map().unwrap();
                assert_eq!(caps.iter().any(|(k, _)| *k == Uint(id)), offered);
                let answer = if selected { profiles(id) } else { vec![] };
                send(
                    &mut s,
                    2,
                    vec![(0, Uint(1)), (1, map(answer)), (3, Array(vec![Uint(4)]))],
                )
                .await;
                let closed = conn.closed().await;
                if selected && !offered {
                    assert!(
                        matches!(closed, quinn::ConnectionError::ApplicationClosed(c) if c.error_code.into_inner()==1 && c.reason.is_empty())
                    );
                }
            });
            let mut c = connect(&remote, addr, &mut store, never_asked)
                .await
                .unwrap();
            let mut offer = ClientHello::ours();
            if offered {
                offer.capabilities.extend(profiles(id));
            }
            let result = c.exchange_hello_offer(SERVER_HELLO_TIMEOUT, offer).await;
            if selected && !offered {
                assert!(
                    matches!(c.failed(result.unwrap_err()).await, Error::Protocol(f) if f.code == wire::Code::ProtocolViolation)
                );
            } else {
                let caps = result.unwrap().capabilities;
                assert_eq!(caps, if selected { profiles(id) } else { vec![] });
                assert_eq!(c.files.is_some(), id == 1 && selected);
                assert_eq!(c.forwarding.is_some(), id == 4 && selected);
                assert_eq!(
                    crate::control::check_request(wire::SESSION_HISTORY, c.history).is_ok(),
                    id == 5 && selected
                );
                let mut pair = Some(crate::consent::Pair::new(0).unwrap());
                assert_eq!(
                    select_client_access(&mut pair, &caps),
                    matches!(id, 2 | 3) && selected
                );
                assert_eq!(pair.is_some_and(|p| p.mount), id == 3 && selected);
                let cell = crate::cover::cell(b"x");
                assert_eq!(
                    crate::cover::data(&cell, crate::cover::selected(&caps)).is_ok(),
                    id == 6 && selected
                );
                c.close().await;
            }
            task.await.unwrap();
        }
    }
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
