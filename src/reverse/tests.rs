use super::*;
use crate::files::tests::Pair as Quic;
const LIMIT: u64 = wire::DEFAULT_MESSAGE_LIMIT;
const SID: SessionId = SessionId([7; 16]);
const WAIT: Duration = Duration::from_secs(4);

fn frame(kind: u64, n: u64, b: &[u8]) -> Message {
    Message::new(kind, vec![(0, Value::Uint(n)), (1, Value::Bytes(b.into()))])
}
#[test]
fn offsets_length_and_digest_are_checked_before_publication() {
    let mut input = Incoming::new(2);
    for m in [
        frame(DATA, 1, b"a"),
        frame(DATA, 0, b""),
        frame(DATA, 0, b"abc"),
    ] {
        assert!(matches!(input.accept(&m), Err(e) if e.code == Code::ProtocolViolation));
    }
    assert!(matches!(
        input.accept(&frame(DATA, 0, b"ab")),
        Ok(Part::Data(b"ab"))
    ));
    for m in [
        frame(END, 2, &[0; 32]),
        frame(END, 1, blake3::hash(b"ab").as_bytes()),
    ] {
        assert!(matches!(input.accept(&m), Ok(Part::End(Status::Integrity))));
    }
    assert!(matches!(
        Incoming::new(0).accept(&frame(END, 0, blake3::hash(b"").as_bytes())),
        Ok(Part::End(Status::Ok))
    ));
}

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Stale,
    OtherSession,
    Consent,
    Start,
    MidCreate,
    CancelCreate,
    EarlyStart,
    Denied,
}
#[tokio::test]
async fn access_denied_after_explicit_refusal_exchanges_fin() {
    timeout(WAIT, client_case(Phase::Denied)).await.unwrap();
}
#[tokio::test]
async fn client_refuses_stale_target_and_revokes_at_each_deadline() {
    for phase in [
        Phase::Stale,
        Phase::OtherSession,
        Phase::Consent,
        Phase::Start,
        Phase::MidCreate,
        Phase::CancelCreate,
        Phase::EarlyStart,
    ] {
        timeout(WAIT, client_case(phase)).await.unwrap();
    }
}
async fn client_case(phase: Phase) {
    let quic = Quic::start().await;
    quic.client.set_max_concurrent_bi_streams(1u32.into());
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let broker = Pair::new(l.local_addr().unwrap().port()).unwrap();
    let mut g = Permissions::new(
        crate::identity::PublicKey::from_spki(b"test").fingerprint(),
        "user",
        SID,
        1,
    );
    let path = std::env::temp_dir().join(format!("stpt-unpublished-{}", SessionId::generate()));
    let client_task = async {
        let streams = quic.client.accept_bi().await.unwrap();
        let mut c = Channel::new(&quic.client, streams, LIMIT);
        c.timers = Timers {
            open: Duration::from_millis(260),
            user: Duration::from_millis(260),
            progress: Duration::from_millis(260),
        };
        let r = client(&mut c, &broker, &mut g, SID, 1).await;
        if phase == Phase::Denied {
            assert!(r.is_ok(), "{r:?}");
            c.outcome(&r);
            return;
        }
        assert_eq!(
            r.as_ref().unwrap_err().code,
            match phase {
                Phase::Stale | Phase::OtherSession => Code::ChannelRejected,
                Phase::CancelCreate => Code::NoError,
                Phase::EarlyStart => Code::ProtocolViolation,
                _ => Code::Timeout,
            }
        );
        c.outcome(&r);
    };
    let remote = async {
        let mut c = Channel::new(&quic.server, quic.server.open_bi().await.unwrap(), LIMIT);
        let id = if phase == Phase::Stale { 2 } else { 1 };
        let target = if phase == Phase::OtherSession {
            SessionId([8; 16])
        } else {
            SID
        };
        c.send(Message::new(
            wire::CHANNEL_OPEN,
            vec![
                (0, Value::Uint(3)),
                (1, Value::Bytes(target.0.into())),
                (2, Value::Uint(id)),
                (3, Value::Uint(2)),
                (4, Value::Uint(2)),
            ],
        ))
        .await
        .unwrap();
        if !matches!(phase, Phase::Stale | Phase::OtherSession) {
            c.expect(PENDING, WAIT).await.unwrap();
            if phase == Phase::Denied {
                let denied = c.expect(DENIED, WAIT).await.unwrap();
                assert!(denied.body.is_empty());
                c.eof().await.unwrap();
                c.fin().unwrap();
                c.abort = None;
                return;
            }
            if phase == Phase::EarlyStart {
                c.send(msg(START)).await.unwrap();
            }
            if matches!(phase, Phase::Start | Phase::MidCreate | Phase::CancelCreate) {
                c.expect(APPROVED, WAIT).await.unwrap();
                assert!(!path.exists());
                if matches!(phase, Phase::MidCreate | Phase::CancelCreate) {
                    c.send(msg(START)).await.unwrap();
                    c.expect(READY, WAIT).await.unwrap();
                    c.data(0, b"a").await.unwrap();
                    if phase == Phase::CancelCreate {
                        return; // Channel drop resets the incomplete operation.
                    }
                }
            }
        }
        assert!(c.next(WAIT).await.is_err());
    };
    let ui = async {
        if matches!(phase, Phase::Stale | Phase::OtherSession) {
            return;
        }
        let mut s = broker.accept(&l).await.unwrap();
        consent::get(&mut s).await.unwrap();
        if phase == Phase::Denied {
            consent::put(&mut s, path.to_str().unwrap().as_bytes())
                .await
                .unwrap();
            assert_eq!(s.read_u8().await.unwrap(), 1);
            s.write_u8(0).await.unwrap();
            return;
        }
        if matches!(phase, Phase::Start | Phase::MidCreate | Phase::CancelCreate) {
            consent::put(&mut s, path.to_str().unwrap().as_bytes())
                .await
                .unwrap();
            assert_eq!(s.read_u8().await.unwrap(), 1);
            s.write_u8(1).await.unwrap();
        } else {
            assert!(s.read_u8().await.is_err());
        }
    };
    tokio::join!(client_task, remote, ui);
    if phase == Phase::Denied {
        assert!(quic.client.close_reason().is_none());
    }
    assert!(!path.exists());
}

#[derive(Debug, Clone, Copy)]
enum Loss {
    BeforeRendezvous,
    Caller,
    Detach,
    Session,
    FinalResult,
}
#[tokio::test]
pub(crate) async fn caller_and_binding_loss_cancel_before_start_and_lost_result_is_unknown() {
    for loss in [
        Loss::BeforeRendezvous,
        Loss::Caller,
        Loss::Detach,
        Loss::Session,
        Loss::FinalResult,
    ] {
        timeout(WAIT, loss_case(loss)).await.unwrap();
    }
}
async fn loss_case(loss: Loss) {
    let q = Quic::start().await;
    q.client.set_max_concurrent_bi_streams(1u32.into());
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let info = AttachmentInfo {
        codec: Default::default(),
        audit: Default::default(),
        #[cfg(target_os = "linux")]
        mount: false,
        attached: std::time::SystemTime::now(),
        connection: q.server.clone(),
        key: crate::authorized::KeyInfo {
            key: [0; 32],
            label: None,
        },
        reverse: Some(slots.clone()),
        max_size: 100,
        progress: WAIT,
        peer_limit: LIMIT,
    };
    let (slot, detached) = watch::channel(None);
    let (session, ended) = watch::channel(false);
    let session_local::Reply::Transfer(pair) = dispatch(
        SID,
        1,
        info,
        detached,
        ended,
        session_local::Action::Create {
            bytes: 0,
            attachment: None,
        },
        slots.clone().try_acquire_owned().unwrap(),
    )
    .unwrap() else {
        panic!()
    };
    let mut data = pair.connect().await.unwrap();
    if matches!(loss, Loss::BeforeRendezvous) {
        slot.send(Some(Code::NoError)).unwrap();
        // Detach releases the only slot even if the caller never connects the
        // lifetime socket. No reverse Channel may be proposed.
        let _permit = slots.acquire().await.unwrap();
        assert!(
            timeout(Duration::from_millis(50), q.client.accept_bi())
                .await
                .is_err()
        );
        return;
    }
    let mut life = pair.connect().await.unwrap();
    let mut c = Channel::new(&q.client, q.client.accept_bi().await.unwrap(), LIMIT);
    c.expect(wire::CHANNEL_OPEN, WAIT).await.unwrap();
    c.send(msg(PENDING)).await.unwrap();
    match loss {
        Loss::BeforeRendezvous => unreachable!(),
        Loss::Caller => life.shutdown().await.unwrap(),
        Loss::Detach => slot.send(Some(Code::NoError)).unwrap(),
        Loss::Session => session.send(true).unwrap(),
        Loss::FinalResult => {
            c.send(msg(APPROVED)).await.unwrap();
            c.expect(START, WAIT).await.unwrap();
            c.send(nmsg(READY, 0)).await.unwrap();
            assert_eq!(consent::get(&mut data).await.unwrap(), b"W");
            c.expect(END, WAIT).await.unwrap();
            c.eof().await.unwrap();
        }
    }
    if matches!(loss, Loss::FinalResult) {
        drop(c);
    } else {
        let _ = c.send(msg(APPROVED)).await;
        assert!(
            c.next(WAIT).await.is_err(),
            "late approval admitted: {loss:?}"
        );
    }
    let status = String::from_utf8(consent::get(&mut life).await.unwrap()).unwrap();
    assert_eq!(
        status.contains("unknown create outcome"),
        matches!(loss, Loss::FinalResult),
        "{status}"
    );
    assert_ne!(status, "+");
}
#[tokio::test]
async fn access_pending_once_before_file_decision() {
    for action_id in [1, 2] {
        for case in PendingCase::ALL
            .into_iter()
            .chain([PendingCase::MountReadyForFile])
        {
            timeout(WAIT, async {
                let q = Quic::start().await;
                q.client.set_max_concurrent_bi_streams(1u32.into());
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let (_local, accepted) = tokio::join!(
                    TcpStream::connect(listener.local_addr().unwrap()),
                    listener.accept()
                );
                let (mut data, _) = accepted.unwrap();
                let serve = async {
                    let mut c = Channel::new(&q.server, q.server.open_bi().await.unwrap(), LIMIT);
                    let action = if action_id == 1 {
                        session_local::Action::Read { attachment: None }
                    } else {
                        session_local::Action::Create {
                            bytes: 0,
                            attachment: None,
                        }
                    };
                    let result = server(
                        &mut c,
                        SID,
                        1,
                        action,
                        &mut data,
                        &AtomicBool::new(false),
                        || Ok(()),
                    )
                    .await;
                    let code = if case.valid() {
                        Code::NoError
                    } else {
                        Code::ProtocolViolation
                    };
                    assert_eq!(result.as_ref().unwrap_err().code, code, "{case:?}");
                    c.outcome(&result);
                };
                let remote = async {
                    let mut c = Channel::new(&q.client, q.client.accept_bi().await.unwrap(), LIMIT);
                    case.reply(&mut c, action_id).await;
                };
                tokio::join!(serve, remote);
            })
            .await
            .unwrap();
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum PendingCase {
    Once,
    Extension,
    MissingBeforeApproval,
    MissingBeforeDenial,
    Duplicate,
    DuplicateApproval,
    DenialAfterStart,
    MessageAfterDenial,
    MountReadyForFile,
}
impl PendingCase {
    pub(super) const ALL: [Self; 8] = [
        Self::Once,
        Self::Extension,
        Self::MissingBeforeApproval,
        Self::MissingBeforeDenial,
        Self::Duplicate,
        Self::DuplicateApproval,
        Self::DenialAfterStart,
        Self::MessageAfterDenial,
    ];
    pub(super) fn valid(self) -> bool {
        matches!(self, Self::Once | Self::Extension)
    }
    pub(super) async fn reply(self, c: &mut Channel, action: u64) {
        let open = c.expect(wire::CHANNEL_OPEN, WAIT).await.unwrap();
        assert_eq!(open.field(3), Some(&Value::Uint(action)));
        match self {
            Self::Once | Self::Extension => {
                let pending = if matches!(self, Self::Extension) {
                    Message::new(PENDING, vec![(99, Value::Text("extension".into()))])
                } else {
                    msg(PENDING)
                };
                c.send(pending).await.unwrap();
                c.send(msg(DENIED)).await.unwrap();
                c.fin().unwrap();
                c.eof().await.unwrap();
                c.abort = None;
                assert!(c.conn.close_reason().is_none());
                return;
            }
            Self::MissingBeforeApproval => c.send(msg(APPROVED)).await.unwrap(),
            Self::MissingBeforeDenial => c.send(msg(DENIED)).await.unwrap(),
            Self::MountReadyForFile => {
                c.send(msg(PENDING)).await.unwrap();
                c.send(msg(APPROVED)).await.unwrap();
                c.expect(START, WAIT).await.unwrap();
                c.send(nmsg(MOUNT_READY, 0)).await.unwrap();
            }
            Self::Duplicate => {
                c.send(msg(PENDING)).await.unwrap();
                c.send(msg(PENDING)).await.unwrap();
            }
            Self::DuplicateApproval | Self::DenialAfterStart => {
                c.send(msg(PENDING)).await.unwrap();
                c.send(msg(APPROVED)).await.unwrap();
                c.expect(START, WAIT).await.unwrap();
                let kind = if matches!(self, Self::DenialAfterStart) {
                    DENIED
                } else {
                    APPROVED
                };
                c.send(msg(kind)).await.unwrap();
            }
            Self::MessageAfterDenial => {
                c.send(msg(PENDING)).await.unwrap();
                c.send(msg(DENIED)).await.unwrap();
                // The server has accepted the denial and is waiting for our FIN.
                c.eof().await.unwrap();
                c.send(msg(APPROVED)).await.unwrap();
            }
        }
        assert!(
            matches!(c.conn.closed().await, quinn::ConnectionError::ApplicationClosed(e)
            if e.error_code == Code::ProtocolViolation.varint()),
            "{self:?}"
        );
    }
}

#[tokio::test]
async fn mount_ready_name_kinds_and_start_order() {
    for (name, field, early, expected) in [
        ("POSIX", Some(Value::Uint(0)), false, Some(0)),
        ("Windows", Some(Value::Uint(1)), false, Some(1)),
        ("unknown", Some(Value::Uint(2)), false, None),
        ("missing", None, false, None),
        ("wrong type", Some(Value::Bool(false)), false, None),
        ("before START", Some(Value::Uint(0)), true, None),
    ] {
        timeout(WAIT, async {
            let q = Quic::start().await;
            q.client.set_max_concurrent_bi_streams(1u32.into());
            let server = async {
                let mut c = Channel::new(&q.server, q.server.open_bi().await.unwrap(), LIMIT);
                c.send(Message::new(wire::CHANNEL_OPEN, vec![
                    (0, Value::Uint(3)), (1, Value::Bytes(SID.0.to_vec())),
                    (2, Value::Uint(1)), (3, Value::Uint(3))])).await.unwrap();
                c.expect(PENDING, WAIT).await.unwrap();
                c.expect(APPROVED, WAIT).await.unwrap();
                let result = start_mount(&mut c).await;
                assert_eq!(result.as_ref().map(|kind| *kind).map_err(|e| e.code),
                           expected.ok_or(Code::ProtocolViolation), "{name}");
                if result.is_ok() { c.fin().unwrap(); }
                c.outcome(&result);
            };
            let client = async {
                let mut c = Channel::new(&q.client, q.client.accept_bi().await.unwrap(), LIMIT);
                c.expect(wire::CHANNEL_OPEN, WAIT).await.unwrap();
                c.send(msg(PENDING)).await.unwrap();
                let ready = Message::new(MOUNT_READY, field.into_iter().map(|v| (0, v)).collect());
                if early {
                    // Coalesce the frames so READY is queued when the server consumes APPROVED.
                    let mut frames = wire::frame(&msg(APPROVED).encode());
                    frames.extend(wire::frame(&ready.encode()));
                    c.tx.write_all(&frames).await.unwrap();
                } else {
                    c.send(msg(APPROVED)).await.unwrap();
                    c.expect(START, WAIT).await.unwrap();
                    c.send(ready).await.unwrap();
                }
                if expected.is_none() {
                    assert!(matches!(q.client.closed().await, quinn::ConnectionError::ApplicationClosed(e)
                        if e.error_code == Code::ProtocolViolation.varint()), "{name}");
                } else {
                    c.eof().await.unwrap();
                    c.abort = None;
                }
            };
            tokio::join!(server, client);
        }).await.expect(name);
    }
}

#[tokio::test]
async fn access_data_read_and_create_block_boundaries() {
    let tail: &[u8] = &[0x80, 1];
    for (name, offset, block, valid) in [
        ("contiguous", 2, tail, true),
        ("gap", 3, &tail[..1], false),
        ("overlap", 1, tail, false),
        ("empty", 2, &[][..], false),
        ("crosses end", 2, &[1, 2, 3][..], false),
    ] {
        let mut frames = vec![frame(DATA, 0, FIRST_BLOCK), frame(DATA, offset, block)];
        let mut chunks = vec![FIRST_BLOCK];
        if valid {
            frames.push(frame(END, 4, blake3::hash(COMPLETE_FILE).as_bytes()));
            chunks.push(block);
        }
        TransferCase {
            length: 4,
            frames,
            chunks,
            result: valid.then_some(Status::Ok),
        }
        .check(name)
        .await;
    }
}

const FIRST_BLOCK: &[u8] = &[0, 0xff];
const COMPLETE_FILE: &[u8] = &[0, 0xff, 0x80, 1];

#[tokio::test]
async fn access_end_read_and_create_verify_count_and_digest() {
    let hash = blake3::hash(COMPLETE_FILE);
    for (name, payload, length, end, result) in [
        (
            "empty",
            &[][..],
            0,
            frame(END, 0, blake3::hash(b"").as_bytes()),
            Some(Status::Ok),
        ),
        (
            "nonempty",
            COMPLETE_FILE,
            4,
            frame(END, 4, hash.as_bytes()),
            Some(Status::Ok),
        ),
        (
            "underreported count",
            COMPLETE_FILE,
            4,
            frame(END, 3, hash.as_bytes()),
            Some(Status::Integrity),
        ),
        (
            "overreported count",
            COMPLETE_FILE,
            4,
            frame(END, 5, hash.as_bytes()),
            Some(Status::Integrity),
        ),
        (
            "short transfer",
            COMPLETE_FILE,
            5,
            frame(END, 4, hash.as_bytes()),
            Some(Status::Integrity),
        ),
        (
            "digest mismatch",
            COMPLETE_FILE,
            4,
            frame(END, 4, blake3::hash(b"other").as_bytes()),
            Some(Status::Integrity),
        ),
        ("missing digest", COMPLETE_FILE, 4, nmsg(END, 4), None),
        (
            "digest type",
            COMPLETE_FILE,
            4,
            Message::new(
                END,
                vec![
                    (0, Value::Uint(4)),
                    (1, Value::Text(hash.to_hex().to_string())),
                ],
            ),
            None,
        ),
        (
            "short digest",
            COMPLETE_FILE,
            4,
            frame(END, 4, &[0; 31]),
            None,
        ),
        (
            "long digest",
            COMPLETE_FILE,
            4,
            frame(END, 4, &[0; 33]),
            None,
        ),
    ] {
        let mut frames = Vec::new();
        let mut chunks = Vec::new();
        if !payload.is_empty() {
            frames.push(frame(DATA, 0, payload));
            chunks.push(payload);
        }
        frames.push(end);
        TransferCase {
            length,
            frames,
            chunks,
            result,
        }
        .check(name)
        .await;
    }
}

struct TransferCase<'a> {
    length: u64,
    frames: Vec<Message>,
    chunks: Vec<&'a [u8]>, // Bytes accepted before the result or protocol error.
    result: Option<Status>, // None denotes a connection-level protocol violation.
}

impl TransferCase<'_> {
    async fn check(&self, name: &str) {
        timeout(WAIT, self.read()).await.expect(name);
        timeout(WAIT, self.create()).await.expect(name);
    }

    async fn send(&self, c: &mut Channel) {
        for message in &self.frames {
            c.send(message.clone()).await.unwrap();
        }
        if let Some(status) = self.result {
            c.fin().unwrap();
            assert_eq!(
                number(&c.expect(RESULT, WAIT).await.unwrap(), 0).unwrap(),
                status as u64
            );
            c.eof().await.unwrap();
            c.abort = None;
        } else {
            assert!(
                matches!(c.conn.closed().await, quinn::ConnectionError::ApplicationClosed(e)
            if e.error_code == Code::ProtocolViolation.varint())
            );
        }
    }

    async fn read(&self) {
        let q = Quic::start().await;
        q.client.set_max_concurrent_bi_streams(1u32.into());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (local, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let receive = async {
            let (mut data, _) = accepted.unwrap();
            let mut c = Channel::new(&q.server, q.server.open_bi().await.unwrap(), LIMIT);
            let result = server(
                &mut c,
                SID,
                1,
                session_local::Action::Read { attachment: None },
                &mut data,
                &AtomicBool::new(false),
                || Ok(()),
            )
            .await;
            assert_eq!(
                result.as_ref().err().map(|e| e.code),
                match self.result {
                    None => Some(Code::ProtocolViolation),
                    Some(Status::Integrity) => Some(Code::InternalError),
                    _ => None,
                }
            );
            c.outcome(&result);
        };
        let send = async {
            let mut c = Channel::new(&q.client, q.client.accept_bi().await.unwrap(), LIMIT);
            c.expect(wire::CHANNEL_OPEN, WAIT).await.unwrap();
            c.send(msg(PENDING)).await.unwrap();
            c.send(msg(APPROVED)).await.unwrap();
            c.expect(START, WAIT).await.unwrap();
            c.send(nmsg(READY, self.length)).await.unwrap();
            self.send(&mut c).await;
        };
        let caller = async {
            let mut local = local.unwrap();
            assert_eq!(consent::get(&mut local).await.unwrap(), b"R");
            for chunk in &self.chunks {
                assert_eq!(consent::get(&mut local).await.unwrap(), *chunk);
            }
            if self.result == Some(Status::Ok) {
                assert!(consent::get(&mut local).await.unwrap().is_empty());
                consent::put(&mut local, b"ok").await.unwrap();
            } else {
                // A failed transfer must not release the spool to the caller.
                assert_eq!(local.read(&mut [0]).await.unwrap(), 0);
            }
        };
        tokio::join!(receive, send, caller);
    }

    async fn create(&self) {
        let q = Quic::start().await;
        q.client.set_max_concurrent_bi_streams(1u32.into());
        let dir = std::env::temp_dir().join(format!("stpt-access-data-{}", SessionId::generate()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("selected");
        let action = Action::CreateFile(self.length);
        let receive = async {
            let mut grants = Permissions::new(
                crate::identity::PublicKey::from_spki(b"test").fingerprint(),
                "user",
                SID,
                1,
            );
            let ticket = grants.propose(SID, 1, action, None).unwrap();
            let (selected, stage) = selection(&path, action).unwrap();
            grants.approve(&ticket, selected).unwrap();
            let mut c = Channel::new(&q.client, q.client.accept_bi().await.unwrap(), LIMIT);
            c.expect(START, WAIT).await.unwrap();
            grants.start(&ticket).unwrap();
            let result = client_data(&mut c, &mut grants, &ticket, action, stage).await;
            assert_eq!(
                result.as_ref().err().map(|e| e.code),
                self.result.is_none().then_some(Code::ProtocolViolation)
            );
            c.outcome(&result);
        };
        let send = async {
            let mut c = Channel::new(&q.server, q.server.open_bi().await.unwrap(), LIMIT);
            c.send(msg(START)).await.unwrap();
            assert_eq!(
                number(&c.expect(READY, WAIT).await.unwrap(), 0).unwrap(),
                self.length
            );
            self.send(&mut c).await;
        };
        tokio::join!(receive, send);
        if self.result == Some(Status::Ok) {
            assert_eq!(std::fs::read(&path).unwrap(), self.chunks.concat());
            std::fs::remove_file(path).unwrap();
        }
        // A cancelled Tokio file write may still hold the Windows delete-pending
        // staging file. Require the directory to become empty within the test deadline.
        loop {
            match std::fs::remove_dir(&dir) {
                Ok(()) => break,
                Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(e) => panic!("remove transfer directory {dir:?}: {e}"),
            }
        }
    }
}

#[tokio::test]
async fn access_result_before_ready_and_after_create() {
    for (before_ready, value, violation) in [
        (true, Some(0), true),
        (true, Some(Status::Access as u64), false),
        (true, None, true),
        (false, Some(u64::MAX), false),
        (false, None, true),
    ] {
        let actions: &[u64] = if before_ready { &[1, 2] } else { &[2] };
        for &action in actions {
            timeout(WAIT, async {
                let q = Quic::start().await;
                q.client.set_max_concurrent_bi_streams(1u32.into());
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let (local, accepted) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
                let mut local_socket = local.unwrap();
                let serve = async {
                    let (mut data, _) = accepted.unwrap();
                    let mut c = Channel::new(&q.server, q.server.open_bi().await.unwrap(), LIMIT);
                    let action = if action == 1 { session_local::Action::Read { attachment: None } }
                                 else { session_local::Action::Create { bytes: 0, attachment: None } };
                    let uncertain = AtomicBool::new(false);
                    let result = server(&mut c, SID, 1, action, &mut data, &uncertain, || Ok(())).await;
                    let error = result.as_ref().unwrap_err();
                    if violation {
                        assert_eq!(error.code, Code::ProtocolViolation);
                    } else {
                        assert_eq!(error.code, Code::InternalError);
                        assert!(error.reason.contains(&value.unwrap().to_string()), "{}", error.reason);
                        assert!(!uncertain.load(Ordering::Relaxed));
                    }
                    c.outcome(&result);
                };
                let client = async {
                    let mut c = Channel::new(&q.client, q.client.accept_bi().await.unwrap(), LIMIT);
                    c.expect(wire::CHANNEL_OPEN, WAIT).await.unwrap();
                    c.send(msg(PENDING)).await.unwrap();
                    c.send(msg(APPROVED)).await.unwrap();
                    c.expect(START, WAIT).await.unwrap();
                    if !before_ready {
                        c.send(nmsg(READY, 0)).await.unwrap();
                        assert_eq!(consent::get(&mut local_socket).await.unwrap(), b"W");
                        c.expect(END, WAIT).await.unwrap();
                        c.eof().await.unwrap();
                    }
                    c.send(value.map_or_else(|| msg(RESULT), |n| nmsg(RESULT, n))).await.unwrap();
                    if violation {
                        assert!(matches!(q.client.closed().await, quinn::ConnectionError::ApplicationClosed(e)
                            if e.error_code == Code::ProtocolViolation.varint()));
                    } else {
                        c.fin().unwrap();
                        if before_ready { c.eof().await.unwrap(); }
                        assert!(q.client.close_reason().is_none());
                        c.abort = None;
                    }
                    if before_ready { assert_eq!(local_socket.read(&mut [0]).await.unwrap(), 0); }
                };
                tokio::join!(serve, client);
            }).await.unwrap();
        }
    }
}

#[tokio::test]
async fn access_result_after_read_requires_status_and_preserves_failure() {
    let path = std::env::temp_dir().join(format!("stpt-read-result-{}", SessionId::generate()));
    std::fs::write(&path, []).unwrap();
    for value in [Some(0), Some(u64::MAX), None] {
        timeout(WAIT, async {
            let q = Quic::start().await;
            q.client.set_max_concurrent_bi_streams(1u32.into());
            let client = async {
                let mut grants = Permissions::new(
                    crate::identity::PublicKey::from_spki(b"test").fingerprint(), "user", SID, 1);
                let action = Action::ReadFile;
                let ticket = grants.propose(SID, 1, action, None).unwrap();
                let (selected, stage) = selection(&path, action).unwrap();
                grants.approve(&ticket, selected).unwrap();
                let mut c = Channel::new(&q.client, q.client.accept_bi().await.unwrap(), LIMIT);
                c.expect(START, WAIT).await.unwrap();
                grants.start(&ticket).unwrap();
                let result = client_data(&mut c, &mut grants, &ticket, action, stage).await;
                match value {
                    None => assert_eq!(result.as_ref().unwrap_err().code, Code::ProtocolViolation),
                    Some(0) => assert!(result.is_ok()),
                    Some(_) => assert!(result.as_ref().unwrap_err().reason.contains(Status::Io.name())),
                }
                c.outcome(&result);
            };
            let server = async {
                let mut c = Channel::new(&q.server, q.server.open_bi().await.unwrap(), LIMIT);
                c.send(msg(START)).await.unwrap();
                c.expect(READY, WAIT).await.unwrap();
                c.expect(END, WAIT).await.unwrap();
                c.eof().await.unwrap();
                c.send(value.map_or_else(|| msg(RESULT), |n| nmsg(RESULT, n))).await.unwrap();
                if value.is_some() {
                    c.fin().unwrap();
                    c.abort = None;
                } else {
                    assert!(matches!(q.server.closed().await, quinn::ConnectionError::ApplicationClosed(e)
                        if e.error_code == Code::ProtocolViolation.varint()));
                }
            };
            tokio::join!(client, server);
            if value.is_some() { assert!(q.client.close_reason().is_none()); }
        }).await.unwrap();
    }
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn access_ready_validates_read_length_and_create_echo() {
    use Value::{Bool, Uint};
    for create in [false, true] {
        let violation = Some(Code::ProtocolViolation);
        let mut cases = vec![
            ("empty", 0, Some(Uint(0)), None),
            ("nonempty", 3, Some(Uint(3)), None),
            ("missing", 3, None, violation),
            ("wrong type", 3, Some(Bool(false)), violation),
            (
                "above wire maximum",
                3,
                Some(Uint(p::MAX_SIZE + 1)),
                violation,
            ),
        ];
        if create {
            cases.extend([
                ("short echo", 3, Some(Uint(2)), violation),
                ("long echo", 3, Some(Uint(4)), violation),
            ]);
        } else {
            cases.push((
                "wire maximum above local limit",
                0,
                Some(Uint(p::MAX_SIZE)),
                Some(Code::LimitExceeded),
            ));
        }
        for (case, length, field, expected) in cases {
            timeout(WAIT, async {
                let q = Quic::start().await;
                q.client.set_max_concurrent_bi_streams(1u32.into());
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let (local, accepted) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
                let mut local = local.unwrap();
                let serve = async {
                    let (mut data, _) = accepted.unwrap();
                    let mut c = Channel::new(&q.server, q.server.open_bi().await.unwrap(), LIMIT);
                    c.max_size = 4;
                    let action = if create { session_local::Action::Create { bytes: length, attachment: None } }
                                 else { session_local::Action::Read { attachment: None } };
                    let result = server(&mut c, SID, 1, action, &mut data, &AtomicBool::new(false), || Ok(())).await;
                    assert_eq!(result.as_ref().err().map(|e| e.code), expected, "{case}");
                    c.outcome(&result);
                };
                let remote = async {
                    let mut c = Channel::new(&q.client, q.client.accept_bi().await.unwrap(), LIMIT);
                    let open = c.expect(wire::CHANNEL_OPEN, WAIT).await.unwrap();
                    assert_eq!(open.field(4).and_then(Value::as_uint), create.then_some(length));
                    c.send(msg(PENDING)).await.unwrap();
                    c.send(msg(APPROVED)).await.unwrap();
                    c.expect(START, WAIT).await.unwrap();
                    c.send(Message::new(READY, field.into_iter().map(|v| (0, v)).collect())).await.unwrap();
                    match expected {
                        Some(Code::ProtocolViolation) => assert!(matches!(q.client.closed().await,
                            quinn::ConnectionError::ApplicationClosed(e) if e.error_code == Code::ProtocolViolation.varint()), "{case}"),
                        Some(Code::LimitExceeded) => {
                            assert!(matches!(c.rx.read(&mut [0]).await, Err(quinn::ReadError::Reset(code)) if code == Code::LimitExceeded.varint()));
                            assert!(q.client.close_reason().is_none());
                        }
                        Some(_) => unreachable!(),
                        None => {
                            let payload = &b"abc"[..length as usize];
                            let mut hash = blake3::Hasher::new();
                            hash.update(payload);
                            if create {
                                assert_eq!(consent::get(&mut local).await.unwrap(), b"W");
                                if !payload.is_empty() {
                                    consent::put(&mut local, payload).await.unwrap();
                                    let data = c.expect(DATA, WAIT).await.unwrap();
                                    assert_eq!(bytes(&data, 1).unwrap(), payload);
                                }
                                let end = c.expect(END, WAIT).await.unwrap();
                                assert_eq!(number(&end, 0).unwrap(), length);
                                assert_eq!(bytes(&end, 1).unwrap(), hash.finalize().as_bytes());
                                c.eof().await.unwrap();
                                c.result(Status::Ok).await.unwrap();
                            } else {
                                assert_eq!(consent::get(&mut local).await.unwrap(), b"R");
                                if !payload.is_empty() {
                                    c.data(0, payload).await.unwrap();
                                    assert_eq!(consent::get(&mut local).await.unwrap(), payload);
                                }
                                c.end(length, hash).await.unwrap();
                                assert!(consent::get(&mut local).await.unwrap().is_empty());
                                consent::put(&mut local, b"ok").await.unwrap();
                                assert_eq!(number(&c.expect(RESULT, WAIT).await.unwrap(), 0).unwrap(), 0);
                                c.eof().await.unwrap();
                            }
                            c.abort = None;
                        }
                    }
                    if expected.is_some() {
                        assert_eq!(local.read(&mut [0]).await.unwrap(), 0, "local transfer started: {case}");
                    }
                };
                tokio::join!(serve, remote);
            }).await.unwrap();
        }
    }
}

#[tokio::test]
async fn access_start_after_cancellation_requires_new_consent() {
    timeout(WAIT, async {
        let q = Quic::start().await;
        q.client.set_max_concurrent_bi_streams(1u32.into());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let broker = Pair::new(listener.local_addr().unwrap().port()).unwrap();
        let grants = Permissions::new(
            crate::identity::PublicKey::from_spki(b"test").fingerprint(),
            "user",
            SID,
            1,
        );
        let dir = std::env::temp_dir().join(format!("stpt-start-{}", SessionId::generate()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("selected");
        let ui = async {
            for _ in 0..2 {
                let mut s = broker.accept(&listener).await.unwrap();
                consent::get(&mut s).await.unwrap();
                consent::put(&mut s, path.to_str().unwrap().as_bytes())
                    .await
                    .unwrap();
                assert_eq!(s.read_u8().await.unwrap(), 1);
                s.write_u8(1).await.unwrap();
            }
        };
        let server = async {
            for cancel in [true, false] {
                let mut c = Channel::new(&q.server, q.server.open_bi().await.unwrap(), LIMIT);
                c.send(Message::new(
                    wire::CHANNEL_OPEN,
                    vec![
                        (0, Value::Uint(3)),
                        (1, Value::Bytes(SID.0.to_vec())),
                        (2, Value::Uint(1)),
                        (3, Value::Uint(2)),
                        (4, Value::Uint(3)),
                    ],
                ))
                .await
                .unwrap();
                c.expect(PENDING, WAIT).await.unwrap();
                c.expect(APPROVED, WAIT).await.unwrap();
                assert!(!path.exists());
                if cancel {
                    // Wait for the Client to process STOP_SENDING before attempting late START.
                    c.rx.stop(Code::NoError.varint()).unwrap();
                    assert_eq!(c.tx.stopped().await.unwrap(), Some(Code::NoError.varint()));
                    assert!(
                        matches!(wire::write_message(&mut c.tx, &msg(START), LIMIT).await,
                        Err(StreamError::Reset(code)) if code == Code::NoError.varint())
                    );
                    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
                } else {
                    c.send(msg(START)).await.unwrap();
                    assert_eq!(number(&c.expect(READY, WAIT).await.unwrap(), 0).unwrap(), 3);
                    c.data(0, b"abc").await.unwrap();
                    let mut hash = blake3::Hasher::new();
                    hash.update(b"abc");
                    c.end(3, hash).await.unwrap();
                    assert_eq!(
                        number(&c.expect(RESULT, WAIT).await.unwrap(), 0).unwrap(),
                        0
                    );
                    c.eof().await.unwrap();
                    c.abort = None;
                    assert_eq!(std::fs::read(&path).unwrap(), b"abc");
                }
            }
            q.server.close(Code::NoError.varint(), b"");
        };
        tokio::join!(
            listen(&q.client, Some(&broker), grants, SID, 1, LIMIT, (3, WAIT)),
            ui,
            server
        );
        std::fs::remove_dir_all(dir).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn access_approved_alone_never_starts_transfer() {
    let actions: &[u64] = if cfg!(target_os = "linux") {
        &[1, 2, 3]
    } else {
        &[1, 2]
    };
    for &action in actions {
        timeout(WAIT, async {
            let q = Quic::start().await;
            q.client.set_max_concurrent_bi_streams(1u32.into());
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let mut broker = Pair::new(listener.local_addr().unwrap().port()).unwrap();
            broker.mount = action == 3;
            let mut grants = Permissions::new(
                crate::identity::PublicKey::from_spki(b"test").fingerprint(),
                "user",
                SID,
                1,
            );
            let dir = std::env::temp_dir().join(format!("stpt-approved-{}", SessionId::generate()));
            std::fs::create_dir(&dir).unwrap();
            let path = if action == 3 {
                dir.clone()
            } else {
                dir.join("file")
            };
            if action == 1 {
                std::fs::write(&path, b"selected file").unwrap();
            }
            let client_task = async {
                let mut c = Channel::new(&q.client, q.client.accept_bi().await.unwrap(), LIMIT);
                c.timers.open = Duration::from_millis(500);
                let result = client(&mut c, &broker, &mut grants, SID, 1).await;
                assert_eq!(result.as_ref().unwrap_err().code, Code::Timeout);
                c.outcome(&result);
            };
            let ui = async {
                let mut socket = broker.accept(&listener).await.unwrap();
                consent::get(&mut socket).await.unwrap();
                consent::put(&mut socket, path.to_str().unwrap().as_bytes())
                    .await
                    .unwrap();
                assert_eq!(socket.read_u8().await.unwrap(), 1);
                socket.write_u8(1).await.unwrap();
                socket // Keep the directory grant live until the START deadline.
            };
            let server = async {
                let mut c = Channel::new(&q.server, q.server.open_bi().await.unwrap(), LIMIT);
                let mut fields = vec![
                    (0, Value::Uint(3)),
                    (1, Value::Bytes(SID.0.to_vec())),
                    (2, Value::Uint(1)),
                    (3, Value::Uint(action)),
                ];
                if action == 2 {
                    fields.push((4, Value::Uint(1)));
                }
                c.send(Message::new(wire::CHANNEL_OPEN, fields))
                    .await
                    .unwrap();
                c.expect(PENDING, WAIT).await.unwrap();
                c.expect(APPROVED, WAIT).await.unwrap();
                // Withhold START and watch the next byte, including a partial frame.
                assert!(
                    matches!(c.rx.read(&mut [0]).await, Err(quinn::ReadError::Reset(code))
                    if code == Code::Timeout.varint()),
                    "transfer started for action {action}"
                );
            };
            let (_, _ui, _) = tokio::join!(client_task, ui, server);
            if action == 2 {
                assert!(!path.exists());
            }
            std::fs::remove_dir_all(dir).unwrap();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn server_deadlines_cover_pending_and_consent_and_reject_duplicate_approval() {
    for phase in [0, 1, 2] {
        timeout(WAIT, async {
            let q = Quic::start().await;
            q.client.set_max_concurrent_bi_streams(1u32.into());
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (_local, accepted) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            );
            let (mut data, _) = accepted.unwrap();
            let serve = async {
                let mut c = Channel::new(&q.server, q.server.open_bi().await.unwrap(), LIMIT);
                c.timers.open = Duration::from_millis(250);
                c.timers.user = Duration::from_millis(250);
                let result = server(
                    &mut c,
                    SID,
                    1,
                    session_local::Action::Read { attachment: None },
                    &mut data,
                    &AtomicBool::new(false),
                    || Ok(()),
                )
                .await;
                let expected = if phase == 2 {
                    Code::ProtocolViolation
                } else {
                    Code::Timeout
                };
                assert_eq!(result.as_ref().unwrap_err().code, expected);
                c.outcome(&result);
            };
            let remote = async {
                let mut c = Channel::new(&q.client, q.client.accept_bi().await.unwrap(), LIMIT);
                c.expect(wire::CHANNEL_OPEN, WAIT).await.unwrap();
                if phase >= 1 {
                    c.send(msg(PENDING)).await.unwrap();
                }
                if phase == 2 {
                    c.send(msg(APPROVED)).await.unwrap();
                    c.expect(START, WAIT).await.unwrap();
                    c.send(msg(APPROVED)).await.unwrap();
                }
                assert!(c.next(WAIT).await.is_err());
            };
            tokio::join!(serve, remote);
            if phase < 2 {
                assert!(q.client.close_reason().is_none());
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn channel_open_mount_requires_selected_capability_3() {
    for offered in [false, true] {
        crate::hello::TEST_VERSIONS
            .scope(&[1], rejected_mount(offered))
            .await;
    }
}

async fn rejected_mount(offered: bool) {
    timeout(WAIT, async {
        use crate::hello::{ClientHello, ServerHello};
        let q = Quic::start().await;
        let ui = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let receiver = async {
            let (mut tx, mut rx) = q.client.open_bi().await.unwrap();
            let mut offer = ClientHello::ours();
            offer.capabilities = vec![(2, crate::files::parameters(1))];
            if offered {
                offer.capabilities.push((3, Value::Uint(1)));
            }
            wire::write_message(&mut tx, &offer.to_message(), LIMIT)
                .await
                .unwrap();
            let reply = wire::read_message(&mut rx, LIMIT).await.unwrap().unwrap();
            let hello = ServerHello::from_message(&reply).unwrap();
            hello.check(&offer).unwrap();
            assert_eq!(crate::hello::reverse_limit(&hello.capabilities), Some(1));
            assert!(!crate::hello::mount(&hello.capabilities));
            let mut broker = Some(Pair::new(ui.local_addr().unwrap().port()).unwrap());
            assert!(crate::client::select_client_access(
                &mut broker,
                &hello.capabilities
            ));
            let broker = broker.unwrap();
            q.client.set_max_concurrent_bi_streams(1u32.into());
            let mut grants = Permissions::new(
                crate::identity::PublicKey::from_spki(b"test").fingerprint(),
                "user",
                SID,
                1,
            );
            let mut channel = Channel::new(&q.client, q.client.accept_bi().await.unwrap(), LIMIT);
            let result = client(&mut channel, &broker, &mut grants, SID, 1).await;
            assert!(matches!(&result, Err(e) if e.code == Code::ChannelRejected));
            channel.outcome(&result);
            drop(channel);
            // Confirm the original control stream still carries bytes after the reset.
            rx.read_exact(&mut [0; 1]).await.unwrap();
            tx.write_all(b"y").await.unwrap();
            assert!(
                timeout(Duration::from_millis(100), ui.accept())
                    .await
                    .is_err()
            );
        };
        let sender = async {
            let (mut tx, mut rx) = q.server.accept_bi().await.unwrap();
            let offer = wire::read_message(&mut rx, LIMIT).await.unwrap().unwrap();
            let reply = ServerHello::answer(&ClientHello::from_message(&offer).unwrap()).unwrap();
            wire::write_message(&mut tx, &reply.to_message(), LIMIT)
                .await
                .unwrap();
            let mut channel = Channel::new(&q.server, q.server.open_bi().await.unwrap(), LIMIT);
            channel
                .send(Message::new(
                    wire::CHANNEL_OPEN,
                    vec![
                        (0, Value::Uint(3)),
                        (1, Value::Bytes(SID.0.to_vec())),
                        (2, Value::Uint(1)),
                        (3, Value::Uint(3)),
                    ],
                ))
                .await
                .unwrap();
            let err = channel.next(WAIT).await.unwrap_err();
            assert_eq!(err.code, Code::ChannelRejected);
            tx.write_all(b"x").await.unwrap();
            let mut ack = [0];
            rx.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack, *b"y");
        };
        tokio::join!(receiver, sender);
    })
    .await
    .unwrap();
}
