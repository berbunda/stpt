// Included in client::tests. The peer encodes replies without the STPT result helpers.
#[tokio::test]
async fn rl007_request_scope() {
    for versions in [&[crate::hello::WIRE_VERSION][..], &[1][..]] {
        crate::hello::TEST_VERSIONS
            .scope(versions, async {
                for invalid in [
                    Some(Value::Uint(1)),
                    Some(Value::Uint(3)),
                    Some(Value::Uint(4)),
                    Some(Value::Uint(5)),
                    Some(Value::Uint(8)),
                    Some(Value::Uint(10)),
                    None,
                    Some(Value::Bool(false)),
                    Some(Value::Uint(0)),
                ] {
                    timeout(
                        Duration::from_secs(10),
                        rl007_exchange(versions[0], invalid),
                    )
                    .await
                    .unwrap();
                }
            })
            .await;
    }
}

async fn rl007_exchange(version: u64, invalid: Option<Value>) {
    use crate::{
        auth::pl006::{field, read, send, server_version},
        cbor::Value::*,
        terminal::SessionId,
    };
    // A final success status is paired with an unsolicited request ID.
    let wrong_id = invalid == Some(Uint(0));
    let key = ServerKey::generate();
    let server = Server {
        endpoint: quic::listen("127.0.0.1:0".parse().unwrap(), &key).unwrap(),
        key: key.public_key(),
    };
    let user = UserKey::generate();
    let public = user.public_key();
    let listener = server.endpoint.clone();
    let cases: &[(u64, Option<u64>)] = if wrong_id {
        &[
            (0, None),
            (2, Some(2)),
            (6, Some(6)),
            (7, Some(7)),
            (9, Some(9)),
            (11, Some(11)),
            (12, Some(2)),
            (0xf0000000, Some(2)),
            (u64::MAX, Some(2)),
        ]
    } else {
        &[]
    };
    let task = tokio::spawn(async move {
        let conn = quic::accept(listener.accept().await.unwrap())
            .await
            .unwrap();
        let (mut tx, mut rx) = server_version(&conn, public.as_spki(), version).await;
        let mut id = 1;
        for &(code, _) in cases {
            let req = read(&mut rx, 30).await;
            assert_eq!(field(&req, 0), &Uint(id));
            assert_eq!(field(&req, 2), &Uint(42));
            send(&mut tx, 29, vec![(0, Uint(id)), (1, Uint(code))]).await;
            id += 1;
            assert_eq!(field(&read(&mut rx, 31).await, 0), &Uint(id));
            send(
                &mut tx,
                29,
                vec![(0, Uint(id)), (1, Uint(0)), (2, Array(vec![]))],
            )
            .await;
            id += 1;
        }
        assert_eq!(field(&read(&mut rx, 30).await, 0), &Uint(id));
        let mut body = vec![(0, Uint(if wrong_id { id + 1 } else { id }))];
        if let Some(value) = invalid {
            body.push((1, value));
        }
        send(&mut tx, 29, body).await;
        assert!(
            matches!(conn.closed().await,quinn::ConnectionError::ApplicationClosed(c) if c.error_code.into_inner()==1)
        );
    });
    let path = store_path(&format!("rl007-{}", server.addr().port()));
    let mut store = TrustStore::load(path.clone()).unwrap();
    let mut client = login_to_offer(
        &server.remote(Some(server.key.fingerprint())),
        server.addr(),
        &mut store,
        &LoginKey::Software(user),
        never_asked,
        (false, false, false, false),
        None,
    )
    .await
    .unwrap();
    let detach = |id| crate::listing::detach_request(id, SessionId([1; 16]), Some(42));
    for &(_, expected) in cases {
        let reply = client.request(detach).await.unwrap();
        assert_eq!(client.failed_result(&reply).await.unwrap(), expected);
        assert!(
            crate::commands::list_all(&mut client)
                .await
                .unwrap()
                .is_empty()
        );
    }
    let outcome = match client.request(detach).await {
        Ok(reply) => client.failed_result(&reply).await,
        Err(e) => Err(e),
    };
    assert!(matches!(outcome,Err(Error::Protocol(f)) if f.code==Code::ProtocolViolation));
    task.await.unwrap();
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
