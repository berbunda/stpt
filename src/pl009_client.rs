#[tokio::test]
async fn pl009_client_inactive_types() {
    timeout(
        Duration::from_secs(90),
        crate::hello::TEST_VERSIONS.scope(&[1], pl009_inactive()),
    )
    .await
    .unwrap();
}

async fn pl009_inactive() {
    use crate::{auth::pl006::*, cbor::Value::*};
    let key = ServerKey::generate();
    let server = Server {
        endpoint: quic::listen("127.0.0.1:0".parse().unwrap(), &key).unwrap(),
        key: key.public_key(),
    };
    let path = store_path(&format!("pl009-{}", server.addr().port()));
    let mut store = TrustStore::load(path.clone()).unwrap();
    let user = UserKey::generate();
    let der = user.public_key().as_spki().to_vec();
    let login = LoginKey::Software(user);
    for (id, kind) in inactive_types() {
        for offered in [false, true] {
            if id == 0 && offered {
                continue;
            }
            let listener = server.endpoint.clone();
            let der = der.clone();
            let task = tokio::spawn(async move {
                let conn = quic::accept(listener.accept().await.unwrap())
                    .await
                    .unwrap();
                let (mut tx, mut rx) = server_checked(&conn, &der, 1, |hello| {
                    let caps = field(hello, 1).as_map().unwrap();
                    assert_eq!(caps.iter().any(|(k, _)| *k == Uint(id)), offered);
                    vec![(99, Null)]
                })
                .await;
                let req = read(&mut rx, 31).await;
                assert_eq!(field(&req, 0), &Uint(1));
                send(&mut tx, kind, vec![]).await;
                assert!(
                    matches!(conn.closed().await, quinn::ConnectionError::ApplicationClosed(c)
                        if c.error_code.into_inner() == 1 && c.reason.is_empty())
                );
            });
            let mut c = connect(
                &server.remote(Some(server.key.fingerprint())),
                server.addr(),
                &mut store,
                never_asked,
            )
            .await
            .unwrap();
            let mut offer = ClientHello::ours();
            if offered {
                offer.capabilities.extend(profiles(id));
            }
            let hello = c
                .exchange_hello_offer(SERVER_HELLO_TIMEOUT, offer)
                .await
                .unwrap();
            assert!(hello.capabilities.is_empty());
            assert!(
                c.authenticate("alice", &login, AUTH_RESULT_TIMEOUT)
                    .await
                    .unwrap()
            );
            assert!(
                matches!(c.open_files().await, Err(StreamError::Failure(f)) if f.code == Code::ChannelRejected)
            );
            assert!(c.forwarding.is_none() && !c.history);
            let result = crate::commands::list_all(&mut c).await;
            assert!(
                matches!(result, Err(Error::Protocol(f)) if f.code == Code::ProtocolViolation),
                "type {kind:#x}, offered {offered}"
            );
            task.await.unwrap();
        }
    }
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[tokio::test]
async fn pl009_client_selection_effects() {
    timeout(
        Duration::from_secs(20),
        crate::hello::TEST_VERSIONS.scope(&[1], pl009_effects()),
    )
    .await
    .unwrap();
}

async fn pl009_effects() {
    use crate::{auth::pl006::*, cbor::Value::*};
    let key = ServerKey::generate();
    let server = Server {
        endpoint: quic::listen("127.0.0.1:0".parse().unwrap(), &key).unwrap(),
        key: key.public_key(),
    };
    let path = store_path(&format!("pl009-effects-{}", server.addr().port()));
    let mut store = TrustStore::load(path.clone()).unwrap();
    let user = UserKey::generate();
    let der = user.public_key().as_spki().to_vec();
    let key = LoginKey::Software(user);
    let remote = server.remote(Some(server.key.fingerprint()));
    let listener = server.endpoint.clone();
    let peer = tokio::spawn(async move {
        // Declined cover must stop before authentication. Selecting mount alone is invalid.
        for id in [6, 3] {
            let conn = quic::accept(listener.accept().await.unwrap())
                .await
                .unwrap();
            let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
            let hello = read(&mut rx, 1).await;
            let caps = field(&hello, 1).as_map().unwrap();
            for (k, v) in profiles(id) {
                assert!(caps.contains(&(Uint(k), v)));
            }
            let answer = if id == 3 { vec![(3, Uint(1))] } else { vec![] };
            send(
                &mut tx,
                2,
                vec![(0, Uint(1)), (1, map(answer)), (3, Array(vec![Uint(4)]))],
            )
            .await;
            let mut byte = [0];
            tokio::select! {
                biased;
                Ok(Some(_)) = rx.read(&mut byte) => panic!("unexpected authentication"),
                Ok(_) = conn.accept_bi() => panic!("unexpected Channel"),
                closed = conn.closed() => assert!(matches!(closed,quinn::ConnectionError::ApplicationClosed(c) if c.error_code.into_inner() == u64::from(id == 3))),
            }
        }
        let conn = quic::accept(listener.accept().await.unwrap())
            .await
            .unwrap();
        let (mut tx, mut rx) = server_checked(&conn, &der, 1, |hello| {
            assert!(
                field(hello, 1)
                    .as_map()
                    .unwrap()
                    .contains(&(Uint(5), Uint(1)))
            );
            vec![(1, map(profiles(5)))]
        })
        .await;
        for (request, after, last) in [(1, 0, 64), (2, 64, 65)] {
            let req = read(&mut rx, 0x4030).await;
            assert_eq!(field(&req, 0), &Uint(request));
            assert_eq!(field(&req, 1), &Bytes(vec![1; 16]));
            assert_eq!(field(&req, 2), &Uint(after));
            let rows = (after + 1..=last)
                .map(|id| Array(vec![Uint(id), Text("x".into())]))
                .collect();
            send(
                &mut tx,
                29,
                vec![
                    (0, Uint(request)),
                    (1, Uint(0)),
                    (2, Array(rows)),
                    (3, Bool(last == 64)),
                ],
            )
            .await;
        }
        assert!(
            matches!(conn.closed().await,quinn::ConnectionError::ApplicationClosed(c) if c.error_code.into_inner()==0)
        );
    });
    let declined = login_to_offer(
        &remote,
        server.addr(),
        &mut store,
        &key,
        never_asked,
        (false, false, false, true),
        None,
    )
    .await;
    assert!(matches!(declined, Err(Error::Terminal(_))));
    let mut c = connect(&remote, server.addr(), &mut store, never_asked)
        .await
        .unwrap();
    let mut offer = ClientHello::ours();
    offer.capabilities.extend(profiles(3));
    let err = c
        .exchange_hello_offer(SERVER_HELLO_TIMEOUT, offer)
        .await
        .unwrap_err();
    assert!(matches!(c.failed(err).await,Error::Protocol(f) if f.code==Code::ProtocolViolation));
    let mut c = login_to_offer(
        &remote,
        server.addr(),
        &mut store,
        &key,
        never_asked,
        (false, false, true, false),
        None,
    )
    .await
    .unwrap();
    let mut login = Login {
        remote: &remote,
        store: &mut store,
        key: &key,
        reattach: Duration::ZERO,
        reverse_policy: c.reverse_policy,
        consent: None,
    };
    let status = perform(&mut c, Action::History("01".repeat(16)), &mut login)
        .await
        .unwrap();
    assert_eq!(status, ExitCode::SUCCESS);
    c.close().await;
    peer.await.unwrap();
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
