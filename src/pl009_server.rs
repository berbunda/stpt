#[tokio::test]
async fn pl009_server_inactive_types() {
    use crate::{auth::pl006::*, cbor::Value::*};
    timeout(
        Duration::from_secs(90),
        crate::hello::TEST_VERSIONS.scope(&[1], async {
            let base = Peer::start(Deadlines::DEFAULT).await;
            for (id, kind) in inactive_types() {
                for offered in [false, true] {
                    if id == 0 && offered {
                        continue;
                    }
                    let p = base.again().await;
                    let (mut tx, mut rx) = p.connection.open_bi().await.unwrap();
                    let mut caps = vec![(99, Null)];
                    if offered {
                        // Unsupported profiles, mount without access, forwarding disabled by policy.
                        caps.push(match id {
                            3 => (3, Uint(1)),
                            4 => profiles(4).pop().unwrap(),
                            _ => (id, Null),
                        });
                    }
                    send(
                        &mut tx,
                        1,
                        vec![(0, Array(vec![Uint(1)])), (1, map(caps)), (99, Null)],
                    )
                    .await;
                    let answer = read(&mut rx, 2).await;
                    assert_eq!(field(&answer, 0), &Uint(1));
                    assert!(
                        answer
                            .as_map()
                            .unwrap()
                            .iter()
                            .all(|(k, v)| *k != Uint(1) || *v == map(vec![]))
                    );
                    tx.write_all(&p.request(&p.user, &p.account)).await.unwrap();
                    assert!(auth_result(&mut rx).await);
                    assert_eq!(request(&mut tx, &mut rx, 1).await, LIST_RESULT);
                    let body = if id == 5 {
                        vec![(0, Uint(2)), (1, Bytes(vec![1; 16])), (2, Uint(0))]
                    } else {
                        vec![]
                    };
                    send(&mut tx, kind, body).await;
                    assert_eq!(
                        p.closed_with().await,
                        Some(Code::ProtocolViolation),
                        "type {kind:#x}, offered {offered}"
                    );
                }
            }
        }),
    )
    .await
    .unwrap();
}
