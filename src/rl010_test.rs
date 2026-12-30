use super::*;
use std::collections::BTreeMap;

// Each endpoint reports runtime tasks, live Quinn timers, open Connections
// and process-wide Rust heap bytes. The two transport endpoints share a heap.
type Counts = [usize; 4];
type Readings = BTreeMap<String, Counts>;

fn read(process: &Process, separate: bool, batch: bool) -> (Readings, Readings) {
    readings(process, separate, batch, 0)
}

fn readings(
    process: &Process,
    separate: bool,
    batch: bool,
    pending: usize,
) -> (Readings, Readings) {
    summarize(process.samples.try_iter(), separate, batch, pending, false)
}

fn summarize(
    lines: impl Iterator<Item = String>,
    separate: bool,
    batch: bool,
    pending: usize,
    pending_private: bool,
) -> (Readings, Readings) {
    let mut peak = Readings::new();
    let mut tail = BTreeMap::<String, Vec<Counts>>::new();
    for line in lines {
        let mut fields = line.split_whitespace().skip(1);
        let role = fields.next().unwrap();
        let sample = std::array::from_fn(|_| fields.next().unwrap().parse::<usize>().unwrap());
        let high = peak.entry(role.into()).or_default();
        for (h, v) in high.iter_mut().zip(sample) {
            *h = (*h).max(v);
        }
        tail.entry(role.into()).or_default().push(sample);
    }
    assert_eq!(
        peak.len(),
        if separate { 3 } else { 1 },
        "missing RL010 instrumentation: {peak:?}"
    );
    let mut idle = Readings::new();
    for (role, samples) in tail {
        if role == "public" && batch {
            // The four partial handshakes must outlive the cancelled and
            // rejected attempts before the normal idle timeout fires.
            assert!(samples.iter().filter(|v| v[1] == 4 && v[2] == 4).count() >= 100);
        }
        let last = samples.last().unwrap();
        assert!(samples.len() >= 5);
        for sample in samples.iter().rev().take(5) {
            assert_eq!(&sample[..3], &last[..3], "unstable {role}");
        }
        let expected = if role == "public" || pending_private {
            pending
        } else {
            0
        };
        assert_eq!(&last[1..3], &[expected, expected], "{role}: {last:?}");
        idle.insert(role, *last);
    }
    (peak, idle)
}

// Keep the relay bound, but never forward the rest of this ClientHello.
async fn initial(key: &PublicKey, profile: TransportProfile) -> Vec<u8> {
    let relay = Relay::bind("127.0.0.1:0").await.unwrap();
    let target = relay.local_addr().unwrap();
    let ep = client(target).unwrap();
    let (cfg, _) = offer(profile, key, Reordered);
    let attempt = tokio::spawn(async move { connect_tls(&ep, target, "localhost", cfg).await });
    let mut b = [0; 2048];
    let (n, _) = relay.recv_from(&mut b).await.unwrap();
    attempt.abort();
    let _ = attempt.await;
    b[..n].to_vec()
}

// Observe the admitted attempts before closing them. Sending a close
// immediately can race admission, especially across a process boundary.
async fn wait_public(process: &Process, expected: usize, recorded: &mut Vec<String>) {
    let mut consecutive = 0;
    for _ in 0..100 {
        sleep(Duration::from_millis(100)).await;
        for line in process.samples.try_iter() {
            recorded.push(line.clone());
            if let Some(fields) = line.strip_prefix("RL010 public ") {
                let mut values = fields.split_whitespace().skip(1);
                let mut next = || values.next().unwrap().parse::<usize>().unwrap();
                if [next(), next()] == [expected; 2] {
                    consecutive += 1;
                    if consecutive == 3 {
                        return;
                    }
                } else {
                    consecutive = 0;
                }
            }
        }
    }
    panic!("public listener did not settle at {expected} timers and connections");
}

async fn exercise(profile: TransportProfile, separate: bool) {
    let account = test_account();
    let user = crate::auth::UserKey::generate();
    let (process, addr, key) = start(profile, separate, &account, &user);
    let control = || bridge_check(addr, &key, profile, &user, &account);
    sleep(Duration::from_secs(2)).await;
    let (_, base) = read(&process, separate, false);
    println!("{profile:?}/{separate} baseline={base:?}");
    timeout(Duration::from_secs(12), control()).await.unwrap();
    sleep(Duration::from_secs(5)).await;
    let (_, warm) = read(&process, separate, false);
    println!("{profile:?}/{separate} warm={warm:?}");
    for (role, values) in warm {
        assert_eq!(&values[..3], &base[&role][..3]);
    }
    let mut first = None::<Readings>;
    for batch in 1..=3 {
        let mut sockets = Vec::new();
        for _ in 0..8 {
            let socket = Relay::bind("127.0.0.1:0").await.unwrap();
            let packet = timeout(Duration::from_secs(3), initial(&key, profile))
                .await
                .unwrap();
            socket.send_to(&packet, addr).await.unwrap();
            sockets.push((socket, peer_close(&packet)));
        }
        let mut recorded = Vec::new();
        wait_public(&process, 8, &mut recorded).await;
        for (socket, close) in &sockets[4..] {
            socket.send_to(close, addr).await.unwrap();
        }
        wait_public(&process, 4, &mut recorded).await;
        for _ in 0..4 {
            timeout(Duration::from_secs(8), run(addr, &key, profile, WrongAlpn))
                .await
                .unwrap();
        }
        sleep(IDLE_TIMEOUT + Duration::from_secs(6)).await;
        let (peak, idle) = summarize(
            recorded.into_iter().chain(process.samples.try_iter()),
            separate,
            true,
            0,
            false,
        );
        println!("{profile:?}/{separate} batch={batch} peak={peak:?} idle={idle:?}");
        assert!(peak["public"][2] >= 4 && peak["public"][1] >= 4);
        for (role, values) in &idle {
            assert_eq!(&values[..3], &base[role][..3], "{role}");
            if let Some(warm) = &first {
                // Bounded slack for runtime caches, independent of batch count.
                assert!(values[3] <= warm[role][3] + 16384, "heap growth: {role}");
            }
        }
        first.get_or_insert(idle);
        drop(sockets);
        timeout(Duration::from_secs(12), control()).await.unwrap();
        sleep(Duration::from_secs(5)).await;
        let (_, recovered) = read(&process, separate, false);
        println!("{profile:?}/{separate} recovered={recovered:?}");
        for (role, values) in recovered {
            assert_eq!(&values[..3], &base[&role][..3]);
        }
    }
}

#[test]
#[ignore = "requires STPT_RL008_BIN built with --features rl010 and an OS Account"]
fn rl010_cleanup() {
    matrix(false);
}

#[test]
#[ignore = "requires STPT_RL008_BIN built with --features rl010 and an OS Account"]
fn rl003_load() {
    matrix(true);
}

fn matrix(load: bool) {
    std::thread::scope(|scope| {
        for profile in [Baseline, Enhanced] {
            for separate in [false, true] {
                scope.spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(async {
                            if load {
                                timeout(Duration::from_secs(240), stress(profile, separate))
                                    .await
                                    .unwrap();
                            } else {
                                exercise(profile, separate).await;
                            }
                        });
                });
            }
        }
    });
}

struct PendingAuthentication {
    _endpoint: Endpoint,
    connection: quinn::Connection,
    _send: quinn::SendStream,
    _recv: quinn::RecvStream,
    relay: tokio::task::JoinHandle<()>,
}

impl Drop for PendingAuthentication {
    fn drop(&mut self) {
        self.connection.close(NO_ERROR, b"");
        self.relay.abort();
    }
}

/// Complete TLS and CLIENT_HELLO through a relay with a chosen public source,
/// then retain both control directions without sending AUTH_REQUEST.
async fn pending_authentication(
    source: &str,
    addr: SocketAddr,
    key: &PublicKey,
    profile: TransportProfile,
) -> PendingAuthentication {
    let relay = Relay::bind(format!("{source}:0")).await.unwrap();
    let target = relay.local_addr().unwrap();
    let relay_task = tokio::spawn(async move {
        let mut client = None;
        let mut packet = [0; 65535];
        loop {
            let (n, from) = relay.recv_from(&mut packet).await.unwrap();
            let to = if from == addr {
                client.expect("server replied before the relayed Initial")
            } else {
                if let Some(client) = client {
                    assert_eq!(from, client);
                } else {
                    client = Some(from);
                }
                addr
            };
            relay.send_to(&packet[..n], to).await.unwrap();
        }
    });
    let endpoint = client(target).unwrap();
    let (cfg, _) = offer(profile, key, Aes);
    let connection = timeout(
        Duration::from_secs(8),
        connect_tls(&endpoint, target, "localhost", cfg),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let offer = crate::hello::ClientHello::ours();
    crate::wire::write_message(
        &mut send,
        &offer.to_message(),
        crate::wire::DEFAULT_MESSAGE_LIMIT,
    )
    .await
    .unwrap();
    let answer = crate::wire::read_message(&mut recv, crate::wire::DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
        .unwrap();
    crate::hello::ServerHello::from_message(&answer)
        .unwrap()
        .check(&offer)
        .unwrap();
    PendingAuthentication {
        _endpoint: endpoint,
        connection,
        _send: send,
        _recv: recv,
        relay: relay_task,
    }
}

async fn stress(profile: TransportProfile, separate: bool) {
    let account = test_account();
    let user = crate::auth::UserKey::generate();
    let (process, addr, key) = start(profile, separate, &account, &user);
    let control = || {
        timeout(
            Duration::from_secs(12),
            bridge_check(addr, &key, profile, &user, &account),
        )
    };
    control().await.unwrap();
    sleep(Duration::from_secs(5)).await;
    let (_, base) = read(&process, separate, false);
    let mut warm = None::<Readings>;
    for batch in 1..=12 {
        let mut held = Vec::new();
        for i in 0..10 {
            if i == 8 {
                sleep(Duration::from_millis(150)).await;
            }
            let socket = Relay::bind("127.0.0.2:0").await.unwrap();
            let packet = initial(&key, profile).await;
            socket.send_to(&packet, addr).await.unwrap();
            held.push((socket, peer_close(&packet)));
        }
        sleep(Duration::from_secs(1)).await;
        let (peak, full) = readings(&process, separate, false, 8);
        println!("{profile:?}/{separate} batch={batch} full={full:?}");
        assert_eq!(peak["public"][2], 8);
        for (socket, _) in &held {
            assert_eq!(
                socket.try_recv_from(&mut [0; 2048]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
        control().await.unwrap();
        if batch == 1 {
            sleep(IDLE_TIMEOUT).await;
        } else {
            // A close in an Initial for a silently ignored attempt would
            // itself be a new Initial once a slot opens.
            for (socket, close) in &held[..8] {
                socket.send_to(close, addr).await.unwrap();
            }
        }
        sleep(Duration::from_secs(5)).await;
        let (peak, idle) = read(&process, separate, false);
        println!("{profile:?}/{separate} batch={batch} peak={peak:?} idle={idle:?}");

        for (role, v) in &idle {
            assert_eq!(&v[..3], &base[role][..3]);
            if let Some(first) = &warm {
                assert!(v[3] <= first[role][3] + 16384, "heap growth: {role}");
            }
        }
        warm.get_or_insert(idle);
    }
    // Eight independent source addresses complete HELLO and withhold AUTH_REQUEST.
    // The reserved authentication capacity must still admit a ninth source.
    let mut held = Vec::new();
    for group in 2..=9 {
        let attempts = if group <= 3 { 8 } else { 1 };
        for _ in 0..attempts {
            held.push(
                pending_authentication(&format!("127.0.0.{group}"), addr, &key, profile).await,
            );
        }
    }
    sleep(Duration::from_secs(1)).await;
    let (peak, fair) = summarize(process.samples.try_iter(), separate, false, 22, separate);
    println!("{profile:?}/{separate} fair={fair:?}");
    assert_eq!(peak["public"][2], 22);
    control().await.unwrap();
    for pending in &held {
        pending.connection.close(NO_ERROR, b"");
    }
    // Keep each relay alive long enough to forward its queued close flight.
    sleep(Duration::from_secs(1)).await;
    drop(held);
    sleep(Duration::from_secs(7)).await;
    let (_, idle) = read(&process, separate, false);
    for (role, v) in idle {
        assert_eq!(&v[..3], &base[&role][..3]);
    }
    control().await.unwrap();
}

#[tokio::test]
#[ignore = "requires STPT_RL008_BIN and an OS Account"]
async fn rl003_auth_release() {
    let account = test_account();
    let user = crate::auth::UserKey::generate();
    for profile in [Baseline, Enhanced] {
        for separate in [false, true] {
            let (_process, addr, key) = start(profile, separate, &account, &user);
            timeout(Duration::from_secs(8), async {
                let ep = client(addr).unwrap();
                let connect = || {
                    let (cfg, _) = offer(profile, &key, Aes);
                    connect_tls(&ep, addr, "localhost", cfg)
                };
                // Finished TLS alone must not release any of these eight slots.
                // Start together so individual retransmission delays do not
                // accumulate against the first peer's HELLO deadline.
                let mut attempts = tokio::task::JoinSet::new();
                for _ in 0..8 {
                    let ep = ep.clone();
                    let (cfg, _) = offer(profile, &key, Aes);
                    attempts.spawn(async move { connect_tls(&ep, addr, "localhost", cfg).await });
                }
                let mut held = Vec::new();
                while let Some(attempt) = attempts.join_next().await {
                    held.push(attempt.unwrap().unwrap());
                }
                println!("{profile:?}/{separate} eight TLS handshakes");
                // Keep the ninth attempt alive so its retransmission is the
                // only contender for the newly available slot.
                let ninth = connect();
                tokio::pin!(ninth);
                assert!(
                    timeout(Duration::from_millis(1600), &mut ninth)
                        .await
                        .is_err()
                );
                let first = &held[0];
                let _control = crate::auth::pl006::client_version(
                    first,
                    &user,
                    &account,
                    crate::hello::WIRE_VERSION,
                )
                .await;
                let _extra = first.open_bi().await.unwrap();
                // The authenticated peer stays connected while another enters.
                println!("{profile:?}/{separate} first authenticated");
                let next = ninth.await.unwrap();
                let _next_control = crate::auth::pl006::client_version(
                    &next,
                    &user,
                    &account,
                    crate::hello::WIRE_VERSION,
                )
                .await;
                assert!(held.iter().all(|c| c.close_reason().is_none()));
            })
            .await
            .unwrap();
            println!("{profile:?}/{separate} authenticated slot reused");
        }
    }
}

#[tokio::test]
#[ignore = "requires STPT_RL008_BIN and an OS Account"]
async fn rl003_serial() {
    let account = test_account();
    let user = crate::auth::UserKey::generate();
    for profile in [Baseline, Enhanced] {
        for separate in [false, true] {
            let (_process, addr, key) = start(profile, separate, &account, &user);
            let ep = client(addr).unwrap();
            let start = std::time::Instant::now();
            let mut held = Vec::new();
            for i in 1..=8 {
                let (cfg, _) = offer(profile, &key, Aes);
                let before = std::time::Instant::now();
                let c = timeout(
                    Duration::from_secs(4),
                    connect_tls(&ep, addr, "localhost", cfg),
                )
                .await
                .unwrap()
                .unwrap();
                println!(
                    "{profile:?}/{separate} serial={i} elapsed={:?} udp={:?}",
                    before.elapsed(),
                    c.stats().udp_tx
                );
                held.push(c);
            }
            println!("{profile:?}/{separate} total={:?}", start.elapsed());
            assert!(
                start.elapsed() < Duration::from_secs(8),
                "serial TLS stalled"
            );
            assert!(held.iter().all(|c| c.close_reason().is_none()));
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires tools/rl003-ipc.sh"]
async fn rl003_ipc_listener() {
    use std::{os::unix::fs::DirBuilderExt, path::Path};
    use tokio::io::AsyncWriteExt;
    let fixture = Path::new("/tmp/rl003/server.toml");
    let (cfg, _) = crate::config::load_server(Some(fixture)).unwrap();
    let signer = cfg.tls_signer.as_ref().unwrap();
    let profile = cfg.transport_profile;
    let key = crate::server::transport_key(&cfg, false)
        .unwrap()
        .public_key();
    let account = test_account();
    let user = crate::auth::UserKey::generate();
    for separate in [false, true] {
        let root = std::env::temp_dir().join(format!("rl003-{}-{separate}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let keys = root.join("authorized_keys");
        crate::authorized::test_support::keys_file(
            &keys,
            &account,
            &format!("{} test\n", user.public_key().to_base64()),
        );
        let config = root.join("server.toml");
        let settings = std::fs::read_to_string(fixture).unwrap();
        std::fs::write(
            &config,
            format!("authorized_keys={keys:?}\nrestartable_transport={separate}\n{settings}"),
        )
        .unwrap();
        let (mut process, addr, _) = launch_server(root, config, key.clone());
        timeout(Duration::from_secs(12), async {
            let control = || bridge_check(addr, &key, profile, &user, &account);
            control().await;
            let mut pipe = crate::tls_signer::ipc_tests::occupy(signer).await.unwrap();
            let pending = control();
            tokio::pin!(pending);
            assert!(
                timeout(Duration::from_millis(500), &mut pending)
                    .await
                    .is_err()
            );
            pipe.write_u8(1).await.unwrap();
            pending.await;
            control().await;
            assert!(process.child.try_wait().unwrap().is_none());
        })
        .await
        .unwrap();
        println!("{profile:?}/{separate} signer blocked, resumed and reauthenticated");
    }
}
