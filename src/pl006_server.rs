#[cfg(any(windows, target_os = "linux"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pl006_server() {
    use crate::{auth::pl006::*, cbor::Value::*};
    #[cfg(windows)]
    let (owner, cmd) = (
        crate::process::Account::current_name().unwrap(),
        "[Console]::WriteLine('ready'); [Console]::WriteLine([Console]::ReadLine())",
    );
    #[cfg(target_os = "linux")]
    let (owner, cmd) = (
        nix::unistd::User::from_uid(nix::unistd::geteuid())
            .unwrap()
            .unwrap()
            .name,
        "echo ready; read x; echo \"$x\"",
    );
    async fn output(r: &mut quinn::RecvStream, needle: &str) -> u64 {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\n") {
            let body = read(r, 7).await;
            let Bytes(data) = field(&body, 0) else {
                panic!("expected data")
            };
            bytes.extend_from_slice(data);
            assert!(bytes.len() < 256);
        }
        assert_eq!(std::str::from_utf8(&bytes).unwrap().trim(), needle);
        bytes.len() as u64
    }
    timeout(
        Duration::from_secs(30),
        crate::hello::TEST_VERSIONS.scope(&[1], async {
            let p = SHORT_IDLE
                .scope((), Peer::start_as(Deadlines::DEFAULT, &owner))
                .await;
            let _control = client(&p.connection, &p.user, &owner).await;
            let (mut s, mut r) = p.connection.open_bi().await.unwrap();
            send(
                &mut s,
                3,
                vec![
                    (0, Uint(1)),
                    (1, Null),
                    (3, Text(cmd.into())),
                    (6, Uint(60)),
                ],
            )
            .await;
            let first = read(&mut r, 6).await;
            let sid = field(&first, 0).clone();
            assert!(matches!(&sid,Bytes(b) if b.len()==16));
            assert_eq!(field(&first, 2), &Uint(0));
            let offset = output(&mut r, "ready").await;
            assert!(matches!(
                p.connection.closed().await,
                quinn::ConnectionError::TimedOut
            ));
            let next = p.again().await;
            let _second = client(&next.connection, &next.user, &owner).await;
            let (mut tx, mut rx) = next.connection.open_bi().await.unwrap();
            send(
                &mut tx,
                3,
                vec![(0, Uint(1)), (1, sid.clone()), (9, Uint(offset))],
            )
            .await;
            let second = read(&mut rx, 6).await;
            assert_eq!(field(&second, 0), &sid);
            assert_ne!(field(&second, 1), field(&first, 1));
            assert_eq!(field(&second, 2), &Uint(offset));
            send(&mut tx, 7, vec![(0, Bytes(b"resumed\n".to_vec()))]).await;
            output(&mut rx, "resumed").await;
            assert_eq!(field(&read(&mut rx, 27).await, 0), &Uint(0));
            next.connection.close(0u32.into(), b"");
        }),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn pl006_server_capabilities() {
    use crate::{auth::pl006::*, cbor::Value::*};
    timeout(
        Duration::from_secs(30),
        crate::hello::TEST_VERSIONS.scope(&[1], async {
            let base = Peer::start(Deadlines::DEFAULT).await;
            for id in 1..=6 {
                for offered in [false, true] {
                    let p = if id == 4 {
                        rg_review::peer().await
                    } else {
                        base.again().await
                    };
                    let (mut s, mut r) = p.connection.open_bi().await.unwrap();
                    let mut caps = if offered { profiles(id) } else { vec![] };
                    caps.push((0x0a0a, Null));
                    send(&mut s, 1, vec![(0, Array(vec![Uint(1)])), (1, map(caps))]).await;
                    let result = read(&mut r, 2).await;
                    assert_eq!(field(&result, 0), &Uint(1));
                    let selected = result
                        .as_map()
                        .unwrap()
                        .iter()
                        .find(|(k, _)| *k == Uint(1))
                        .map(|(_, v)| v.clone())
                        .unwrap_or_else(|| map(vec![]));
                    #[cfg(target_os = "linux")]
                    let mount = crate::fuse_mount::available();
                    #[cfg(not(target_os = "linux"))]
                    let mount = false;
                    let expected = if !offered {
                        vec![]
                    } else if id == 3 && !mount {
                        profiles(2)
                    } else {
                        profiles(id)
                    };
                    assert_eq!(
                        selected,
                        map(expected),
                        "capability {id}, offered {offered}"
                    );
                    p.connection.close(0u32.into(), b"");
                }
            }
        }),
    )
    .await
    .unwrap();
}
