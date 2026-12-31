use crate::cbor::{self, Value};
use crate::wire::*;
use crate::{auth, control, file_protocol, forwarding, hello, terminal};

// Fixed seed for repeatable sampling. This generator is only used in this test.
struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn index(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn mutate(&mut self, bytes: &mut Vec<u8>) {
        let end = bytes.len();
        let pos = self.index(end + 1);
        match self.index(5) {
            0 => bytes.truncate(pos),
            1 => bytes.insert(pos, self.next() as u8),
            2 if pos < end => {
                bytes.remove(pos);
            }
            3 if pos < end => bytes[pos] ^= 1 << self.index(8),
            _ if pos < end => bytes[pos] = self.next() as u8,
            _ => bytes.push(self.next() as u8),
        }
    }
}

fn corpus() -> Vec<Message> {
    use Value::{Bytes, Uint};
    let client = hello::ClientHello {
        versions: vec![hello::WIRE_VERSION],
        capabilities: vec![(crate::files::CAPABILITY, crate::files::parameters(8))],
        limits: Default::default(),
    };
    let mut seeds = vec![
        client.to_message(),
        hello::ClientHello {
            versions: vec![0x0A0A_0A0A, hello::WIRE_VERSION],
            limits: hello::Limits {
                max_message: DEFAULT_MESSAGE_LIMIT + 1,
            },
            ..client.clone()
        }
        .to_message(),
        hello::ServerHello::answer(&client).unwrap().to_message(),
        hello::ServerHello {
            limits: hello::Limits {
                max_message: DEFAULT_MESSAGE_LIMIT + 1,
            },
            ..hello::ServerHello::answer_with_files(&client, 4).unwrap()
        }
        .to_message(),
        control::request_result(u64::MAX, Code::SessionNotFound),
        control::request_result(0, Code::NoError),
        file_protocol::result(0, file_protocol::Status::Ok, None),
        file_protocol::result(0, file_protocol::Status::NotFound, None),
        file_protocol::result(
            0,
            file_protocol::Status::Ok,
            Some(Value::Map(vec![(Uint(0), Uint(1)), (Uint(1), Uint(42))])),
        ),
        crate::listing::list_result(2, vec![], false),
        auth::result_message(true),
        auth::result_message(false),
        terminal::Attached {
            session: terminal::SessionId([1; 16]),
            attachment: 1,
            offset: 0,
            modes: vec![],
        }
        .to_message(),
        terminal::Attached {
            session: terminal::SessionId([1; 16]),
            attachment: 2,
            offset: 256,
            modes: b"\x1b[?1049h".to_vec(),
        }
        .to_message(),
        crate::listing::detach_request(0, terminal::SessionId([1; 16]), None),
        crate::listing::detach_request(1, terminal::SessionId([2; 16]), Some(0)),
        crate::listing::detach_request(u64::MAX, terminal::SessionId([3; 16]), Some(u64::MAX)),
        crate::listing::terminate_request(0, terminal::SessionId([4; 16]), false),
        crate::listing::terminate_request(u64::MAX, terminal::SessionId([5; 16]), true),
        Message::new(
            SESSION_TERMINATE,
            vec![
                (0, Uint(3)),
                (1, Bytes(vec![6; 16])),
                (2, Value::Bool(false)),
            ],
        ),
        crate::listing::list_request(24, None, None),
        crate::listing::list_request(25, Some(terminal::SessionId([1; 16])), None),
        crate::listing::list_request(26, None, Some(terminal::SessionId([2; 16]))),
        crate::listing::list_request(
            27,
            Some(terminal::SessionId([3; 16])),
            Some(terminal::SessionId([2; 16])),
        ),
        terminal::Size {
            columns: 80,
            rows: 24,
            width: 0,
            height: 0,
        }
        .resize_message(),
        terminal::data(TERMINAL_DATA, b"sample"),
        crate::cover::cell(b"sample"),
        crate::cover::cell(&[]),
        terminal::data(TERMINAL_STDERR, &[0, 0xff, 0x80]),
        terminal::signal(1),
        terminal::eof(),
        Message::new(FILES_READY, vec![]),
        Message::new(FILES_READY, vec![(99, Value::Null)]),
        terminal::Exit::Code(0).to_message(),
        terminal::Exit::Code(u32::MAX).to_message(),
        terminal::Exit::Signal {
            id: 9,
            core_dumped: true,
        }
        .to_message(),
    ];
    seeds.extend(file_request_cases());
    seeds.extend(auth_request_cases());
    seeds.extend(channel_open_cases().into_iter().map(|(_, m, _)| m));
    seeds
}

fn file_request_cases() -> Vec<Message> {
    use Value::{Array, Bool, Bytes, Text, Uint};
    let mut cases = Vec::new();
    for path in [
        Array(vec![Uint(0), Array(vec![Bytes(b"sample".to_vec())])]),
        Array(vec![
            Uint(1),
            Text("C".into()),
            Array(vec![Text("sample".into())]),
        ]),
    ] {
        for kind in [1, 2, 3, 4, 5, 6, 7, 99] {
            let mut fields = vec![(0, Uint(0)), (1, Uint(kind)), (2, path.clone())];
            match kind {
                1 => fields.extend([
                    (6, Uint(2)),
                    (
                        7,
                        Array(vec![Uint(2), Uint(8), Uint(4), Bytes(vec![0; 32])]),
                    ),
                ]),
                2 => fields.extend([
                    (4, Bool(false)),
                    (5, Uint(8)),
                    (6, Uint(1)),
                    (7, Array(vec![Uint(1), Bytes(vec![1; 32])])),
                ]),
                7 => fields.extend([(3, path.clone()), (4, Bool(true))]),
                _ => {}
            }
            cases.push(Message::new(FILE_REQUEST, fields));
        }
    }
    cases
}

#[test]
fn file_request_fields_by_operation() {
    for case in file_request_cases() {
        let wire = Message::decode(&case.encode()).unwrap();
        let parsed = file_protocol::Request::parse(&wire).unwrap();
        assert_eq!(parsed.id, 0);
        assert_eq!(Some(&Value::Uint(parsed.kind)), wire.field(1));
        assert_eq!(Some(&parsed.path), wire.field(2));
        assert_eq!(parsed.destination.as_ref(), wire.field(3));
        assert_eq!(
            parsed.replace,
            matches!(wire.field(4), Some(Value::Bool(true)))
        );
        assert_eq!(parsed.length, wire.field(5).and_then(Value::as_uint));
        assert_eq!(
            parsed.algorithm,
            wire.field(6).and_then(Value::as_uint).unwrap_or(1)
        );
        assert_eq!(parsed.resume.as_ref(), wire.field(7));
        for (index, (key, _)) in wire.body.iter().enumerate() {
            let mut malformed = wire.clone();
            malformed.body[index].1 = Value::Null;
            let violation = |m: &Message| {
                assert!(
                    matches!(file_protocol::Request::parse(m), Err(f) if f.code == Code::ProtocolViolation),
                    "{m:?}"
                )
            };
            violation(&malformed);
            if matches!(key, Value::Uint(0 | 1 | 2 | 3 | 5)) {
                malformed.body.remove(index);
                violation(&malformed);
            }
        }
    }
}

fn auth_request_cases() -> [Message; 2] {
    let user = auth::UserKey::generate();
    [
        user.request(&[1; 32], "alice").to_message(),
        user.signed_request(&[2; 32], "alice", vec![vec![1].into()])
            .to_message(),
    ]
}

#[test]
fn auth_request_field_contracts() {
    fn check(message: &Message, expected: Result<(), Code>) {
        let decoded = Message::decode(&message.encode()).unwrap();
        let actual = auth::AuthRequest::from_message(&decoded)
            .map(|_| ())
            .map_err(|e| e.code);
        assert_eq!(actual, expected);
    }
    let invalid = Err(Code::ProtocolViolation);
    for seed in auth_request_cases() {
        check(&seed, Ok(()));
        for (key, _) in &seed.body {
            let mut changed = seed.clone();
            changed.body.retain(|(k, _)| k != key);
            check(&changed, invalid);
            changed.body.push((key.clone(), Value::Null));
            check(&changed, invalid);
        }
        let mut extended = seed.clone();
        extended.body.push((Value::Uint(99), Value::Null));
        check(&extended, Ok(()));
        let with = |key, value| {
            let mut m = seed.clone();
            m.body.retain(|(k, _)| *k != Value::Uint(key));
            m.body.push((Value::Uint(key), value));
            m
        };
        for (key, len) in [(2, 1974), (3, 3309)] {
            if seed.field(key).is_some() {
                for n in [len - 1, len + 1] {
                    check(&with(key, Value::Bytes(vec![0; n])), invalid);
                }
            }
        }
        check(&with(1, Value::Text("é".repeat(128))), Ok(()));
        check(
            &with(1, Value::Text(format!("{}x", "é".repeat(128)))),
            Err(Code::LimitExceeded),
        );
        if seed.field(4).is_none() {
            check(&with(4, Value::Bytes(vec![0; 37])), invalid);
        }
        let chain = |lengths: &[usize]| {
            Value::Array(lengths.iter().map(|n| Value::Bytes(vec![1; *n])).collect())
        };
        if seed.field(5).is_some() {
            check(&with(5, chain(&[])), invalid);
            check(&with(5, Value::Array(vec![Value::Null])), invalid);
            check(&with(5, chain(&[1; 5])), invalid);
            check(&with(5, chain(&[12 * 1024; 4])), Ok(()));
            check(&with(5, chain(&[48 * 1024, 1])), Err(Code::LimitExceeded));
        } else {
            check(&with(5, chain(&[1])), invalid);
        }
    }
}

// Required keys here describe the wire grammar. A flow's target also depends
// on its live rule, which is checked separately by the forwarding dispatcher.
pub(crate) fn channel_open_cases() -> Vec<(&'static str, Message, &'static [u64])> {
    use Value::{Bytes, Null, Uint};
    let open = |kind, fields: Vec<(u64, Value)>| {
        let mut body = vec![(0, Uint(kind))];
        body.extend(fields);
        Message::new(CHANNEL_OPEN, body)
    };
    let sid = || Bytes(vec![7; 16]);
    let target = || forwarding::socket_value("127.0.0.1:843".parse().unwrap());
    let mut cases: Vec<(_, _, &'static [u64])> = vec![
        ("terminal create", open(1, vec![(1, Null)]), &[0, 1]),
        (
            "terminal attach",
            open(
                1,
                vec![
                    (1, sid()),
                    (7, Uint(1)),
                    (8, Value::Bool(true)),
                    (9, Uint(0)),
                ],
            ),
            &[0, 1],
        ),
        ("files", open(2, vec![]), &[0]),
        (
            "access read",
            open(3, vec![(1, sid()), (2, Uint(1)), (3, Uint(1))]),
            &[0, 1, 2, 3],
        ),
        (
            "access create",
            open(
                3,
                vec![(1, sid()), (2, Uint(1)), (3, Uint(2)), (4, Uint(0))],
            ),
            &[0, 1, 2, 3, 4],
        ),
        (
            "access mount",
            open(3, vec![(1, sid()), (2, Uint(1)), (3, Uint(3))]),
            &[0, 1, 2, 3],
        ),
        (
            "local rule",
            open(4, vec![(1, Uint(1)), (2, target())]),
            &[0, 1, 2],
        ),
        (
            "remote rule",
            open(4, vec![(1, Uint(2)), (3, target())]),
            &[0, 1, 3],
        ),
        ("dynamic rule", open(4, vec![(1, Uint(3))]), &[0, 1]),
        ("local or remote flow", open(5, vec![(1, Uint(0))]), &[0, 1]),
        (
            "dynamic flow",
            open(5, vec![(1, Uint(0)), (2, target())]),
            &[0, 1],
        ),
    ];
    for pty in [false, true] {
        for command in [
            None,
            Some(terminal::Command::Line("echo".into())),
            Some(terminal::Command::Argv(vec!["echo".into(), "x".into()])),
        ] {
            let open = terminal::Open {
                term: pty.then(|| "xterm".into()),
                size: pty.then_some(terminal::Size {
                    columns: 80,
                    rows: 24,
                    width: 0,
                    height: 0,
                }),
                command,
                ..Default::default()
            };
            cases.push(("terminal create parameters", open.to_message(), &[0, 1]));
        }
    }
    cases
}

fn valid_open_body(m: &Message) -> bool {
    use crate::channel_open::Opening;
    match Opening::parse(m) {
        Opening::Terminal(r) => r.is_ok(),
        Opening::Flow(r) => r.is_ok(),
        Opening::Rule(r) => r.is_ok(),
        Opening::Other(crate::files::KIND) => true,
        Opening::Other(3) => crate::reverse::parse_open(m, true).is_ok(),
        _ => false,
    }
}

#[test]
fn channel_open_required_fields() {
    let check = |m: &Message| valid_open_body(&Message::decode(&m.encode()).unwrap());
    for (name, mut m, keys) in channel_open_cases() {
        m.body.push((Value::Uint(99), Value::Null));
        assert!(check(&m), "{name}");
        for &key in keys {
            let mut bad = m.clone();
            bad.body.retain(|(k, _)| *k != Value::Uint(key));
            assert!(!check(&bad), "{name}: missing key {key}");
            bad.body.push((Value::Uint(key), Value::Bool(false)));
            assert!(!check(&bad), "{name}: boolean at key {key}");
        }
        if control::channel_kind(&m) == Ok(3) {
            let mut short_id = m.clone();
            short_id
                .body
                .iter_mut()
                .find(|(k, _)| *k == Value::Uint(1))
                .unwrap()
                .1 = Value::Bytes(vec![0; 15]);
            assert!(!check(&short_id), "{name}: short Session ID");
            assert_eq!(
                crate::reverse::parse_open(&m, false).is_ok(),
                name != "access mount"
            );
            if m.field(4).is_none() {
                m.body.push((Value::Uint(4), Value::Uint(0)));
                assert!(!check(&m), "{name}: unexpected file size");
            } else {
                let size = &mut m
                    .body
                    .iter_mut()
                    .find(|(k, _)| *k == Value::Uint(4))
                    .unwrap()
                    .1;
                *size = Value::Uint(crate::file_protocol::MAX_SIZE + 1);
                assert!(!check(&m), "{name}: excessive file size");
            }
        }
        if matches!(control::channel_kind(&m), Ok(1 | 2 | 4)) {
            assert!(
                matches!(crate::reverse::parse_open(&m, true), Err(f) if f.code == Code::ProtocolViolation),
                "{name}: forbidden Server opener on a client-access connection"
            );
        }
    }
}

#[test]
fn terminal_signal_ids_and_types() {
    for id in (0..=15).chain([99, u64::MAX]) {
        assert_eq!(
            parse_body(&terminal::signal(id)),
            Some((1..=7).contains(&id))
        );
    }
    for value in [
        Value::Nint(0),
        Value::Text("1".into()),
        Value::Bool(true),
        Value::Bytes(vec![1]),
        Value::Null,
        Value::Array(vec![]),
        Value::Map(vec![]),
    ] {
        assert_eq!(
            parse_body(&Message::new(TERMINAL_SIGNAL, vec![(0, value)])),
            Some(false)
        );
    }
    assert_eq!(
        parse_body(&Message::new(TERMINAL_SIGNAL, vec![])),
        Some(false)
    );
}

#[test]
fn terminal_resize_fields() {
    for key in 1..=4 {
        for value in [
            None,
            Some(Value::Uint(0)),
            Some(Value::Uint(1)),
            Some(Value::Uint(65535)),
            Some(Value::Uint(65536)),
            Some(Value::Uint(u64::MAX)),
            Some(Value::Nint(0)),
            Some(Value::Bool(true)),
            Some(Value::Text("80".into())),
            Some(Value::Bytes(vec![80])),
            Some(Value::Null),
            Some(Value::Array(vec![])),
            Some(Value::Map(vec![])),
        ] {
            let mut fields = vec![
                (1, Value::Uint(80)),
                (2, Value::Uint(24)),
                (3, Value::Uint(640)),
                (4, Value::Uint(480)),
            ];
            fields.retain(|(field, _)| *field != key);
            if let Some(value) = value {
                fields.push((key, value));
            }
            let message = Message::new(TERMINAL_RESIZE, fields);
            let decoded = Message::decode(&message.encode()).unwrap();
            check_resize(&decoded);
        }
    }
}

fn check_resize(message: &Message) -> bool {
    let expected = [1, 2, 3, 4].map(|key| match message.field(key) {
        None if key >= 3 => Some(0),
        Some(Value::Uint(n)) if key >= 3 || *n != 0 => u16::try_from(*n).ok(),
        _ => None,
    });
    let expected = match expected {
        [Some(cols), Some(rows), Some(w), Some(h)] => Ok([cols, rows, w, h]),
        _ => Err(Code::ProtocolViolation),
    };
    let parsed = terminal::Size::from_resize(message)
        .map(|s| [s.columns, s.rows, s.width, s.height])
        .map_err(|failure| failure.code);
    assert_eq!(parsed, expected, "{message:?}");
    parsed.is_ok()
}

#[test]
fn rl007_history_result_scope() {
    use Value::Uint;
    for code in (1..=12).chain([0xf000_0000, u64::MAX]) {
        let reply = Message::new(REQUEST_RESULT, vec![(0, Uint(1)), (1, Uint(code))]);
        let result = crate::history::decode(&reply, 0);
        match code {
            1 | 3 | 4 | 5 | 8 | 10 => {
                assert_eq!(result.unwrap_err().code, Code::ProtocolViolation);
                assert_eq!(parse_body(&reply), Some(false));
            }
            _ => {
                let expected = if code >= 12 { 2 } else { code };
                assert_eq!(result.unwrap().unwrap_err(), expected);
                assert_eq!(parse_body(&reply), Some(true));
            }
        }
    }
}

#[test]
fn request_result_payload_depends_on_pending_request() {
    use Value::{Array, Bool, Text, Uint};
    let mut result = crate::listing::list_result(7, vec![], false);
    assert_eq!(
        crate::listing::list_of(&result, None).unwrap(),
        (vec![], false)
    );
    assert_eq!(
        crate::history::decode(&result, 0).unwrap_err().code,
        Code::ProtocolViolation
    );
    result.body.push((Uint(3), Bool(false)));
    assert_eq!(
        crate::history::decode(&result, 0).unwrap().unwrap(),
        (vec![], false)
    );
    let history = Message::new(
        REQUEST_RESULT,
        vec![
            (0, Uint(7)),
            (1, Uint(0)),
            (2, Array(vec![Array(vec![Uint(1), Text("line".into())])])),
            (3, Bool(false)),
        ],
    );
    assert_eq!(
        crate::history::decode(&history, 0).unwrap().unwrap(),
        (vec![(1, "line")], false)
    );
    assert_eq!(
        crate::listing::list_of(&history, None).unwrap_err().code,
        Code::ProtocolViolation
    );
}

fn check_exit(message: &Message) -> bool {
    use terminal::Exit;
    let core = match message.field(2) {
        None => Some(false),
        Some(Value::Bool(flag)) => Some(*flag),
        _ => None,
    };
    let expected = match (message.field(0), message.field(1), core) {
        (Some(Value::Uint(code)), None, Some(_)) => u32::try_from(*code).ok().map(Exit::Code),
        (None, Some(Value::Uint(id)), Some(core_dumped)) => Some(Exit::Signal {
            id: if *id <= 14 { *id } else { 0 },
            core_dumped,
        }),
        _ => None,
    };
    let parsed = Exit::from_message(message).map_err(|failure| failure.code);
    assert_eq!(
        parsed,
        expected.ok_or(Code::ProtocolViolation),
        "{message:?}"
    );
    parsed.is_ok()
}

#[test]
fn terminal_exit_field_combinations() {
    use Value::{Bool, Uint};
    let wrong = [
        Value::Nint(0),
        Value::Text("1".into()),
        Value::Bytes(vec![1]),
        Value::Bool(true),
        Value::Null,
        Value::Array(vec![]),
        Value::Map(vec![]),
    ];
    let codes = [
        None,
        Some(Uint(0)),
        Some(Uint(255)),
        Some(Uint(u32::MAX.into())),
        Some(Uint(1 << 32)),
    ]
    .into_iter()
    .chain(wrong.iter().cloned().map(Some));
    let signals: Vec<_> = std::iter::once(None)
        .chain((0..=15).chain([u64::MAX]).map(|id| Some(Uint(id))))
        .chain(wrong.iter().cloned().map(Some))
        .collect();
    let flags = [
        None,
        Some(Bool(false)),
        Some(Bool(true)),
        Some(Uint(0)),
        Some(Uint(1)),
        Some(Value::Nint(0)),
        Some(Value::Text("true".into())),
        Some(Value::Bytes(vec![1])),
        Some(Value::Array(vec![])),
        Some(Value::Map(vec![])),
        Some(Value::Null),
    ];
    for code in codes {
        for signal in &signals {
            for flag in &flags {
                let fields = [(0, &code), (1, signal), (2, flag)]
                    .into_iter()
                    .filter_map(|(key, value)| value.clone().map(|value| (key, value)))
                    .collect();
                let bytes = Message::new(TERMINAL_EXIT, fields).encode();
                check_exit(&Message::decode(&bytes).unwrap());
            }
        }
    }
}

fn valid_hello_maps(m: &Message) -> bool {
    let valid_caps = match m.field(1) {
        None => true,
        Some(Value::Map(fields)) => fields.iter().all(|(k, _)| matches!(k, Value::Uint(_))),
        _ => false,
    };
    let valid_limits = match m.field(2) {
        None => true,
        Some(Value::Map(fields)) => fields.iter().all(|(k, v)| {
            k.is_int()
                && (*k != Value::Uint(0)
                    || matches!(v, Value::Uint(n) if *n >= DEFAULT_MESSAGE_LIMIT))
        }),
        _ => false,
    };
    valid_caps && valid_limits
}

pub(crate) fn parse_body(m: &Message) -> Option<bool> {
    Some(match m.kind {
        CLIENT_HELLO => {
            let valid_versions = matches!(m.field(0), Some(Value::Array(v))
                if !v.is_empty() && v.iter().all(|n| matches!(n, Value::Uint(id) if *id <= u32::MAX as u64)));
            let parsed = hello::ClientHello::from_message(m);
            let expected = if valid_versions && valid_hello_maps(m) {
                Ok(())
            } else {
                Err(Code::ProtocolViolation)
            };
            assert_eq!(
                parsed.as_ref().map(|_| ()).map_err(|f| f.code),
                expected,
                "{m:?}"
            );
            if let Ok(offer) = &parsed {
                // Independent ordering for the enabled (non-GREASE) versions.
                let expected_version = hello::supported_versions()
                    .iter()
                    .copied()
                    .filter(|id| offer.versions.contains(id))
                    .max_by_key(|id| (*id < 0x8000_0000, *id))
                    .ok_or(Code::VersionNegotiationFailed);
                assert_eq!(
                    hello::ServerHello::answer(offer)
                        .map(|h| h.version)
                        .map_err(|f| f.code),
                    expected_version
                );
            }
            parsed.is_ok()
        }
        SERVER_HELLO => {
            let version = m
                .field(0)
                .and_then(Value::as_uint)
                .filter(|v| *v <= u32::MAX as u64);
            let methods = m
                .field(3)
                .and_then(Value::as_array)
                .filter(|items| !items.is_empty())
                .and_then(|items| items.iter().map(Value::as_uint).collect::<Option<Vec<_>>>());
            let expected = version
                .zip(methods)
                .filter(|_| valid_hello_maps(m))
                .ok_or(Code::ProtocolViolation);
            let parsed = hello::ServerHello::from_message(m)
                .map(|h| (h.version, h.auth_methods))
                .map_err(|f| f.code);
            assert_eq!(parsed, expected, "{m:?}");
            parsed.is_ok()
        }
        AUTH_REQUEST => auth::AuthRequest::from_message(m).is_ok(),
        AUTH_RESULT => {
            let expected = match m.field(0) {
                Some(Value::Bool(success)) => Ok(*success),
                _ => Err(Code::ProtocolViolation),
            };
            let decoded = auth::result_from_message(m).map_err(|failure| failure.code);
            assert_eq!(decoded, expected);
            decoded.is_ok()
        }
        REQUEST_RESULT => {
            let expected = match (m.field(0), m.field(1)) {
                (Some(Value::Uint(id)), Some(Value::Uint(code))) => match *code {
                    0 | 2 | 6 | 7 | 9 | 11 => Ok((*id, *code)),
                    12.. => Ok((*id, 2)),
                    _ => Err(Code::ProtocolViolation),
                },
                _ => Err(Code::ProtocolViolation),
            };
            let parsed = control::request_id(m)
                .and_then(|id| control::result_code(m).map(|code| (id, code)))
                .map_err(|f| f.code);
            assert_eq!(parsed, expected, "{m:?}");
            parsed.is_ok()
        }
        SESSION_DETACH => {
            let expected = match (m.field(0), m.field(1), m.field(2)) {
                (Some(Value::Uint(id)), Some(Value::Bytes(bytes)), attachment)
                    if bytes.len() == 16 && matches!(attachment, None | Some(Value::Uint(_))) =>
                {
                    Ok((
                        *id,
                        crate::requests::Request::Detach {
                            session: terminal::SessionId(bytes.as_slice().try_into().unwrap()),
                            attachment: attachment.and_then(Value::as_uint),
                        },
                    ))
                }
                _ => Err(Code::ProtocolViolation),
            };
            let parsed = control::request_id(m)
                .and_then(|id| crate::requests::parse(m).map(|op| (id, op)))
                .map_err(|f| f.code);
            assert_eq!(parsed, expected, "{m:?}");
            parsed.is_ok()
        }
        SESSION_TERMINATE => {
            let expected = match (m.field(0), m.field(1), m.field(2)) {
                (Some(Value::Uint(id)), Some(Value::Bytes(bytes)), force)
                    if bytes.len() == 16 && matches!(force, None | Some(Value::Bool(_))) =>
                {
                    Ok((
                        *id,
                        crate::requests::Request::Terminate {
                            session: terminal::SessionId(bytes.as_slice().try_into().unwrap()),
                            force: matches!(force, Some(Value::Bool(true))),
                        },
                    ))
                }
                _ => Err(Code::ProtocolViolation),
            };
            let parsed = control::request_id(m)
                .and_then(|id| crate::requests::parse(m).map(|op| (id, op)))
                .map_err(|f| f.code);
            assert_eq!(parsed, expected, "{m:?}");
            parsed.is_ok()
        }
        SESSION_LIST => {
            let parsed = control::request_id(m).and_then(|_| crate::requests::parse(m));
            let valid = matches!(m.field(0), Some(Value::Uint(_)))
                && [1, 2].into_iter().all(|key| match m.field(key) {
                    None => true,
                    Some(Value::Bytes(id)) => id.len() == 16,
                    _ => false,
                });
            assert_eq!(parsed.is_ok(), valid, "SESSION_LIST body: {m:?}");
            parsed.is_ok()
        }
        TERMINAL_ATTACHED => {
            let valid = matches!(m.field(0), Some(Value::Bytes(id)) if id.len() == 16)
                && matches!(m.field(1), Some(Value::Uint(_)))
                && matches!(m.field(2), Some(Value::Uint(_)))
                && matches!(m.field(3), None | Some(Value::Bytes(_)));
            let parsed = terminal::Attached::from_message(m);
            assert_eq!(parsed.is_ok(), valid);
            parsed.is_ok()
        }
        TERMINAL_SIGNAL => {
            let expected = match m.field(0) {
                Some(Value::Uint(id @ 1..=7)) => Ok(terminal::platform_signal(*id).unwrap()),
                _ => Err(Code::ProtocolViolation),
            };
            let parsed = crate::attachment::signal_of(m)
                .map(|s| s as i32)
                .map_err(|f| f.code);
            assert_eq!(parsed, expected, "{m:?}");
            parsed.is_ok()
        }
        TERMINAL_RESIZE => check_resize(m),
        crate::cover::CELL => {
            let valid = m.body.len() == 1
                && matches!(m.field(0),Some(Value::Bytes(b)) if b.len()==255 && b[0]<255 && b.iter().skip(1+usize::from(b[0])).all(|&x| x==0));
            assert_eq!(crate::cover::bytes(m).is_ok(), valid);
            valid
        }
        TERMINAL_DATA | TERMINAL_STDERR => {
            let expected = match m.field(0) {
                Some(Value::Bytes(bytes)) if !bytes.is_empty() => Ok(bytes.as_slice()),
                _ => Err(Code::ProtocolViolation),
            };
            let parsed = terminal::data_of(m).map_err(|error| error.code);
            assert_eq!(parsed, expected);
            parsed.is_ok()
        }
        // EOF has no required fields. The Attachment checks direction and input state.
        TERMINAL_EOF => true,
        // FILES_READY has only extension fields; the receiver checks channel and phase.
        FILES_READY => true,
        TERMINAL_EXIT => check_exit(m),
        file_protocol::RESULT => {
            let mut valid = false;
            for kind in [3, 5] {
                let decoded = crate::file_client::final_result(m, kind);
                let outcome = match (m.field(0), m.field(1)) {
                    (Some(Value::Uint(0)), Some(Value::Uint(code)))
                        if m.field(2).is_some() == (kind == 3 && *code == 0) =>
                    {
                        Some(*code)
                    }
                    _ => None,
                };
                match outcome {
                    Some(0) => assert!(decoded.is_ok()),
                    Some(code) => assert!(
                        matches!(decoded, Err(crate::file_client::Error::Remote(s)) if s == file_protocol::Status::from_value(code))
                    ),
                    None => assert!(
                        matches!(decoded, Err(crate::file_client::Error::Protocol(f)) if f.code == Code::ProtocolViolation)
                    ),
                }
                valid |= outcome.is_some()
                    && m.field(2).is_none_or(|meta| {
                        [0, 1]
                            .into_iter()
                            .any(|path| file_protocol::validate_metadata(meta, path).is_ok())
                    });
            }
            valid
        }
        FILE_REQUEST => file_protocol::Request::parse(m).is_ok(),
        CHANNEL_OPEN => valid_open_body(m),
        _ => return None,
    })
}

#[test]
#[ignore = "repeatable release parser fuzz campaign"]
fn release_parser_fuzz() {
    let seeds = corpus();
    let encoded: Vec<_> = seeds.iter().map(Message::encode).collect();
    for seed in &seeds {
        assert_eq!(parse_body(seed), Some(true));
    }
    let mut rng = Generator(0x5354_5054_0000_0002);
    let (mut values, mut envelopes, mut accepted, mut rejected) = (0, 0, 0, 0);
    for case in 0..100_000 {
        let index = rng.index(seeds.len());
        let bytes = match case % 3 {
            0 => (0..rng.index(257)).map(|_| rng.next() as u8).collect(),
            1 => {
                let mut bytes = encoded[index].clone();
                for _ in 0..=rng.index(4) {
                    rng.mutate(&mut bytes);
                }
                bytes
            }
            _ => {
                let mut m = seeds[index].clone();
                if m.body.is_empty() {
                    m.body.push((Value::Uint(rng.next()), Value::Null));
                }
                let field = rng.index(m.body.len());
                match rng.index(4) {
                    0 => {
                        m.body.remove(field);
                    }
                    1 => m.body[field].1 = Value::Uint(rng.next()),
                    2 => m.body[field].1 = Value::Null,
                    _ => m.body[field].1 = Value::Array(vec![Value::Bool(true)]),
                }
                m.encode()
            }
        };
        let value = cbor::decode(&bytes);
        if let Ok(v) = &value {
            values += 1;
            assert_eq!(cbor::encode(v), bytes, "CBOR round trip at case {case}");
        }
        let expected_envelope = matches!(&value, Ok(Value::Array(items))
            if matches!(items.as_slice(), [Value::Uint(_), Value::Map(fields)]
                if fields.iter().all(|(key, _)| key.is_int())));
        let message = Message::decode(&bytes);
        assert_eq!(
            message.is_ok(),
            expected_envelope,
            "envelope at case {case}"
        );
        if let Ok(m) = message {
            envelopes += 1;
            assert_eq!(m.encode(), bytes, "message round trip at case {case}");
            match parse_body(&m) {
                Some(true) => accepted += 1,
                Some(false) => rejected += 1,
                None => (),
            }
        }
    }
    assert!(accepted > 0 && rejected > 0);
    println!(
        "100000 cases: {values} CBOR values, {envelopes} envelopes, {accepted} bodies accepted, {rejected} bodies rejected"
    );
}
