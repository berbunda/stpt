use super::*;
use std::collections::BTreeSet;

pub(super) const CALL: u64 = 0x4019;
pub(super) const REPLY: u64 = 0x401a;
pub(super) type Components = Vec<Vec<u8>>;

pub(super) async fn exchange(c: &mut Channel, call: &Message, name_kind: u64) -> R<Message> {
    c.send(call.clone()).await?;
    let reply = c.expect(REPLY, c.timers.progress).await?;
    validate_reply(call, &reply, name_kind)?;
    Ok(reply)
}

pub(super) fn validate_reply(call: &Message, reply: &Message, kind: u64) -> R<()> {
    if reply.kind != REPLY {
        return Err(invalid());
    }
    let status = number(reply, 0)?;
    let op = number(call, 0)?;
    let key = if status != 0 || op == 5 { 0 } else { op };
    if (1..=4).any(|i| (i == key) != reply.field(i).is_some()) {
        return Err(invalid());
    }
    if status != 0 {
        return Ok(());
    }
    match op {
        1 => {
            p::validate_metadata(reply.field(1).ok_or_else(invalid)?, kind)?;
        }
        2 => {
            let mut names = BTreeSet::new();
            for entry in reply
                .field(2)
                .and_then(Value::as_array)
                .ok_or_else(invalid)?
            {
                let fields = entry
                    .as_array()
                    .filter(|a| a.len() == 2)
                    .ok_or_else(invalid)?;
                if !p::valid_entry_name(&fields[0], kind)
                    || !names.insert(crate::cbor::encode(&fields[0]))
                {
                    return Err(invalid());
                }
                p::validate_metadata(&fields[1], kind)?;
            }
        }
        3 => {
            number(reply, 3)?;
        }
        4 if bytes(reply, 4)?.len() as u64 <= number(call, 4)? => {}
        5 => {}
        _ => return Err(invalid()),
    }
    Ok(())
}
fn components(m: &Message) -> R<Components> {
    let items = m.field(1).and_then(Value::as_array).ok_or_else(invalid)?;
    items
        .iter()
        .map(|v| match v {
            Value::Bytes(b) if p::valid_entry_name(v, 0) => Ok(b.clone()),
            _ => Err(invalid()),
        })
        .collect()
}
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Op {
    Stat(Components),
    List(Components),
    Open(Components),
    Read(u64, u64, usize),
    Close(u64),
    Unknown,
}
pub(super) fn parse(m: &Message) -> R<Op> {
    if m.kind != CALL {
        return Err(invalid());
    }
    let k = number(m, 0)?;
    let required: &[u64] = match k {
        1..=3 => &[1],
        4 => &[2, 3, 4],
        5 => &[2],
        _ => return Ok(Op::Unknown),
    };
    if (1..=4).any(|i| required.contains(&i) != m.field(i).is_some()) {
        return Err(invalid());
    }
    Ok(match k {
        1 => Op::Stat(components(m)?),
        2 => Op::List(components(m)?),
        3 => Op::Open(components(m)?),
        4 => {
            let offset = number(m, 3)?;
            let n = number(m, 4)?;
            if offset > p::MAX_SIZE || !(1..=p::MAX_CHUNK as u64).contains(&n) {
                return Err(invalid());
            }
            Op::Read(number(m, 2)?, offset, n as usize)
        }
        5 => Op::Close(number(m, 2)?),
        _ => unreachable!(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Value::{Array, Bool, Bytes, Uint};

    #[test]
    fn mount_call_fields_for_each_operation() {
        let path = vec![b"sample".to_vec()];
        let fields = [
            Array(vec![Bytes(path[0].clone())]),
            Uint(7),
            Uint(42),
            Uint(3),
        ];
        for (kind, required, expected) in [
            (1, &[1][..], Op::Stat(path.clone())),
            (2, &[1][..], Op::List(path.clone())),
            (3, &[1][..], Op::Open(path)),
            (4, &[2, 3, 4][..], Op::Read(7, 42, 3)),
            (5, &[2][..], Op::Close(7)),
        ] {
            let mut body = vec![(0, Uint(kind))];
            body.extend(
                required
                    .iter()
                    .map(|&k| (k, fields[k as usize - 1].clone())),
            );
            assert_eq!(parse(&Message::new(CALL, body.clone())).unwrap(), expected);
            for key in 0..=4 {
                let mut changed = body.clone();
                if key == 0 || required.contains(&key) {
                    changed.retain(|(k, _)| *k != key);
                    assert_eq!(
                        parse(&Message::new(CALL, changed.clone()))
                            .unwrap_err()
                            .code,
                        Code::ProtocolViolation,
                        "op {kind}, missing {key}"
                    );
                    changed.push((key, Bool(false)));
                } else {
                    changed.push((key, fields[key as usize - 1].clone()));
                }
                assert_eq!(
                    parse(&Message::new(CALL, changed)).unwrap_err().code,
                    Code::ProtocolViolation,
                    "op {kind}, invalid {key}"
                );
            }
        }
        assert_eq!(parse(&nmsg(CALL, u64::MAX)).unwrap(), Op::Unknown);
    }

    #[tokio::test]
    async fn mount_reply_is_only_sent_by_client() {
        timeout(Duration::from_secs(4), async {
            let q = crate::files::tests::Pair::start().await;
            q.client.set_max_concurrent_bi_streams(1u32.into());
            let call = Message::new(CALL, vec![(0, Uint(5)), (2, Uint(7))]);
            let server = async {
                let mut c = Channel::new(
                    &q.server,
                    q.server.open_bi().await.unwrap(),
                    wire::DEFAULT_MESSAGE_LIMIT,
                );
                let reply = exchange(&mut c, &call, 0).await.unwrap();
                assert_eq!(number(&reply, 0).unwrap(), 0);
                c.send(reply).await.unwrap();
                assert!(
                    matches!(q.server.closed().await, quinn::ConnectionError::ApplicationClosed(e)
                    if e.error_code == Code::ProtocolViolation.varint())
                );
            };
            let client = async {
                let mut c = Channel::new(
                    &q.client,
                    q.client.accept_bi().await.unwrap(),
                    wire::DEFAULT_MESSAGE_LIMIT,
                );
                assert_eq!(parse(&c.next(OPEN).await.unwrap()).unwrap(), Op::Close(7));
                c.send(nmsg(REPLY, 0)).await.unwrap();
                let result = parse(&c.next(OPEN).await.unwrap());
                assert_eq!(result.as_ref().unwrap_err().code, Code::ProtocolViolation);
                c.outcome(&result);
            };
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }

    #[test]
    fn mount_reply_fields_match_each_outstanding_call() {
        let path = Array(vec![Bytes(b"sample".to_vec())]);
        let calls = [
            Message::new(CALL, vec![(0, Uint(1)), (1, path.clone())]),
            Message::new(CALL, vec![(0, Uint(2)), (1, Array(vec![]))]),
            Message::new(CALL, vec![(0, Uint(3)), (1, path)]),
            Message::new(
                CALL,
                vec![(0, Uint(4)), (2, Uint(7)), (3, Uint(42)), (4, Uint(2))],
            ),
            Message::new(CALL, vec![(0, Uint(5)), (2, Uint(7))]),
        ];
        let meta = Value::Map(vec![(Uint(0), Uint(1)), (Uint(1), Uint(44))]);
        let entry = Array(vec![Bytes(b"sample".to_vec()), meta.clone()]);
        let payloads = [meta, Array(vec![entry]), Uint(7), Bytes(vec![0, 255])];
        let mut successes = Vec::new();
        for (i, value) in payloads.iter().enumerate() {
            successes.push(Message::new(
                REPLY,
                vec![(0, Uint(0)), (i as u64 + 1, value.clone())],
            ));
        }
        successes.push(nmsg(REPLY, 0));
        for (i, call) in calls.iter().enumerate() {
            let check = |reply: &Message, valid| {
                assert_eq!(
                    validate_reply(call, reply, 0).err().map(|e| e.code),
                    if valid {
                        None
                    } else {
                        Some(Code::ProtocolViolation)
                    },
                    "call {call:?}, reply {reply:?}"
                );
            };
            for (j, success) in successes.iter().enumerate() {
                check(success, i == j);
            }
            let success = &successes[i];
            for (key, _) in &success.body {
                let mut missing = success.clone();
                missing.body.retain(|(k, _)| k != key);
                check(&missing, false);
                missing.body.push((key.clone(), Bool(false)));
                check(&missing, false);
            }
            for (j, payload) in payloads.iter().enumerate() {
                if i != j {
                    let mut extra = success.clone();
                    extra.body.push((Uint(j as u64 + 1), payload.clone()));
                    check(&extra, false);
                }
            }
            for status in [Status::NotFound as u64, u64::MAX] {
                check(&nmsg(REPLY, status), true);
                for (j, value) in payloads.iter().enumerate() {
                    check(
                        &Message::new(
                            REPLY,
                            vec![(0, Uint(status)), (j as u64 + 1, value.clone())],
                        ),
                        false,
                    );
                }
            }
        }
        for n in [0, 1, 2, 3] {
            let reply = Message::new(REPLY, vec![(0, Uint(0)), (4, Bytes(vec![0; n]))]);
            assert_eq!(
                validate_reply(&calls[3], &reply, 0).err().map(|e| e.code),
                (n > 2).then_some(Code::ProtocolViolation)
            );
        }
    }

    #[tokio::test]
    async fn mount_call_from_client_closes_connection() {
        timeout(Duration::from_secs(4), async {
            let q = crate::files::tests::Pair::start().await;
            q.client.set_max_concurrent_bi_streams(1u32.into());
            let call = Message::new(CALL, vec![(0, Uint(1)), (1, Array(vec![]))]);
            let server = async {
                let mut c = Channel::new(
                    &q.server,
                    q.server.open_bi().await.unwrap(),
                    wire::DEFAULT_MESSAGE_LIMIT,
                );
                let result = exchange(&mut c, &call, 0).await;
                assert_eq!(result.as_ref().unwrap_err().code, Code::ProtocolViolation);
                c.outcome(&result);
            };
            let client = async {
                let mut c = Channel::new(
                    &q.client,
                    q.client.accept_bi().await.unwrap(),
                    wire::DEFAULT_MESSAGE_LIMIT,
                );
                let received = c.expect(CALL, OPEN).await.unwrap();
                assert_eq!(parse(&received).unwrap(), Op::Stat(vec![]));
                c.send(received).await.unwrap();
                assert!(
                    matches!(q.client.closed().await, quinn::ConnectionError::ApplicationClosed(e)
                    if e.error_code == Code::ProtocolViolation.varint())
                );
            };
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }
}
