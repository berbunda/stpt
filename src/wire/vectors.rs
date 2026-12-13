//! RK005: byte-exact PK002 examples, independent of the protocol checkout.
use crate::cbor::{self, Value};
use crate::wire::*;
use crate::{
    auth, control, cover, file_protocol as file, forwarding as forward, hello, requests, terminal,
};
use serde_json::Value as Json;

const SNAPSHOT: &str = include_str!("../../tests/data/pk002.json");

fn corpus() -> Json {
    let v: Json = serde_json::from_str(SNAPSHOT).unwrap();
    assert_eq!(v["format"], 1);
    assert_eq!(v["wire_version"], hello::WIRE_VERSION);
    v
}

#[test]
fn matches_protocol_checkout_when_present() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../stpt-protocol");
    if path.try_exists().unwrap() {
        let source = std::fs::read_to_string(path.join("specs/vectors.json")).unwrap();
        assert!(
            source.replace("\r\n", "\n") == SNAPSHOT.replace("\r\n", "\n"),
            "PK002 changed: review and refresh tests/data/pk002.json"
        );
    }
}

fn hex(j: &Json) -> Vec<u8> {
    let s = j.as_str().unwrap();
    assert!(s.is_ascii() && s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn value(j: &Json) -> Value {
    match j {
        Json::Bool(b) => Value::Bool(*b),
        Json::Null => Value::Null,
        Json::String(s) => Value::Text(s.clone()),
        Json::Number(n) => Value::Uint(n.as_u64().unwrap()),
        Json::Array(a) => Value::Array(a.iter().map(value).collect()),
        Json::Object(m) if m.len() == 1 && m.contains_key("hex") => Value::Bytes(hex(&m["hex"])),
        Json::Object(m) => {
            let mut fields: Vec<_> = m
                .iter()
                .map(|(key, v)| {
                    let key = match key.parse::<i64>().unwrap() {
                        n if n < 0 => Value::Nint(!n as u64),
                        n => Value::Uint(n as u64),
                    };
                    (key, value(v))
                })
                .collect();
            fields.sort_by_cached_key(|(k, _)| cbor::encode(k));
            Value::Map(fields)
        }
    }
}

fn message(row: &Json) -> Message {
    let Value::Map(body) = value(&row["body"]) else {
        panic!("expected map")
    };
    Message {
        kind: row["type"].as_u64().unwrap(),
        body,
    }
}

fn get(v: &Json, kind: u64) -> Message {
    message(
        v["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["type"] == kind)
            .unwrap_or_else(|| panic!("missing PK002 type {kind:#x}")),
    )
}

#[test]
fn length_boundaries() {
    let v = corpus();
    let lengths = v["lengths"].as_array().unwrap();
    assert_eq!(lengths.len(), 9);
    for row in lengths {
        let n = row["length"].as_u64().unwrap();
        let prefix = hex(&row["prefix_hex"]);
        assert_eq!(varint_size(prefix[0]), prefix.len());
        assert_eq!(decode_varint(&prefix), n);
        assert_eq!(encode_varint(n), prefix);
    }
}

#[test]
fn all_message_frames() {
    let v = corpus();
    let mut seen = std::collections::BTreeSet::new();
    for row in v["messages"].as_array().unwrap() {
        let name = &row["name"];
        let expected = message(row);
        assert!(seen.insert(expected.kind), "duplicate {name}");
        let bytes = hex(&row["frame_hex"]);
        assert_eq!(frame(&expected.encode()), bytes, "encode {name}");
        let size = varint_size(bytes[0]);
        assert_eq!(decode_varint(&bytes[..size]) as usize, bytes.len() - size);
        let decoded = Message::decode(&bytes[size..]).unwrap();
        assert_eq!(decoded, expected, "decode {name}");
        if matches!(decoded.kind,1..=8 | 24..=31 | FILES_READY | FILE_REQUEST | file::RESULT | cover::CELL)
        {
            assert_eq!(
                crate::parser_fuzz::parse_body(&decoded),
                Some(true),
                "{name}"
            );
        }
    }
    assert_eq!(seen.len(), 40);
}

#[test]
fn negotiation_and_proof() {
    let v = corpus();
    let offer = hello::ClientHello::from_message(&get(&v, CLIENT_HELLO)).unwrap();
    let selected = hello::ServerHello::from_message(&get(&v, SERVER_HELLO)).unwrap();
    selected.check(&offer).unwrap();
    let answer = hello::ServerHello::answer_with_files(&offer, 1).unwrap();
    assert_eq!(answer.version, selected.version);
    assert_eq!(answer.capabilities, selected.capabilities);
    let req = auth::AuthRequest::from_message(&get(&v, AUTH_REQUEST)).unwrap();
    let a = &v["authentication"];
    let exporter = hex(&a["exporter_hex"]).try_into().unwrap();
    assert_eq!(
        auth::signed_data(&exporter, req.method, &req.account, &req.key),
        hex(&a["signed_cbor_hex"])
    );
    assert_eq!(req.public_key().fingerprint().to_string(), a["fingerprint"]);
    assert!(req.signature_valid(&exporter));
    assert!(!req.signature_valid(&hex(&a["wrong_exporter_hex"]).try_into().unwrap()));
}

#[test]
fn capability_messages() {
    let v = corpus();
    let m = |kind| get(&v, kind);
    let mut exchange =
        file::Exchange::new(&file::Request::parse(&m(FILE_REQUEST)).unwrap()).unwrap();
    assert_eq!(m(file::ACCEPTED), file::accepted(0, 3, 1));
    exchange.outgoing(&m(file::ACCEPTED)).unwrap();
    let data = m(file::DATA);
    let mut hash = file::Hash::new(1).unwrap();
    hash.update(file::bytes(&data, 0, 0, 3).unwrap());
    let end = m(file::END);
    assert_eq!(
        file::verify_end(&end, 0, 3, 3, hash.finish()).unwrap(),
        file::Status::Ok
    );
    exchange.outgoing(&end).unwrap();
    exchange.incoming(&m(file::RECEIVED)).unwrap();
    exchange.outgoing(&m(file::RESULT)).unwrap();
    let entries = m(file::ENTRIES);
    file::id(&entries, 0).unwrap();
    let batch = entries.field(1).unwrap().as_array().unwrap();
    let entry = batch[0].as_array().unwrap();
    assert!(file::valid_entry_name(&entry[0], 0));
    file::validate_metadata(&entry[1], 0).unwrap();
    crate::reverse::check_vectors(m);
    let endpoint = "127.0.0.1:8080".parse().unwrap();
    assert_eq!(
        forward::Status::Ok.reply(forward::CONNECTED, Some(endpoint)),
        m(forward::CONNECTED)
    );
    for (kind, socket) in [(forward::READY, false), (forward::CONNECTED, true)] {
        assert_eq!(
            forward::outcome(&m(kind), kind, socket).unwrap().0,
            forward::Status::Ok
        );
    }
    assert_eq!(
        m(forward::DATA),
        Message::new(forward::DATA, vec![(0, Value::Bytes(b"abc".to_vec()))])
    );
    control::check_request(SESSION_HISTORY, true).unwrap();
    assert!(matches!(
        requests::parse(&m(SESSION_HISTORY)),
        Ok(requests::Request::History { after: 24, .. })
    ));
    assert_eq!(cover::data(&m(cover::CELL), true).unwrap(), b"abc");
    assert_eq!(cover::cell(b"abc"), m(cover::CELL));
}

fn validate(v: &Json, row: &Json, m: &Message) -> Result<(), Failure> {
    match (row["context"].as_str().unwrap(), m.kind) {
        ("", CLIENT_HELLO) => hello::ClientHello::from_message(m).map(drop),
        ("CLIENT_HELLO", SERVER_HELLO) => {
            let offer = hello::ClientHello::from_message(&get(v, CLIENT_HELLO)).unwrap();
            hello::ServerHello::from_message(m)?.check(&offer)
        }
        ("", TERMINAL_DATA) => terminal::data_of(m).map(drop),
        ("", SESSION_TERMINATE) => requests::parse(m).map(drop),
        ("FILE_ACCEPTED", file::DATA) => file::bytes(m, 0, 0, 3).map(drop),
        ("flow", forward::CONNECTED) => forward::outcome(m, forward::CONNECTED, true).map(drop),
        ("no-capability-5", SESSION_HISTORY) => control::check_request(m.kind, false),
        ("covered", _) => cover::data(m, true).map(drop),
        ("", _) if row["case"] == "unknown-type" => control::check_request(m.kind, true),
        _ => panic!("unexpected decoded input for {}", row["case"]),
    }
}

#[tokio::test]
async fn rejected_frames() {
    let v = corpus();
    let cases = v["rejections"].as_array().unwrap();
    assert_eq!(cases.len(), 24);
    let pair = crate::files::tests::Pair::start().await;
    for row in cases {
        let case = &row["case"];
        let (mut send, _recv) = pair.client.open_bi().await.unwrap();
        send.write_all(&hex(&row["frame_hex"])).await.unwrap();
        send.finish().unwrap();
        let (_send, mut recv) = pair.server.accept_bi().await.unwrap();
        let error = match read_message(&mut recv, DEFAULT_MESSAGE_LIMIT).await {
            Err(StreamError::Failure(f))
                if matches!(row["section"].as_str(), Some("7.2" | "7.4")) =>
            {
                f
            }
            Ok(Some(m)) => validate(&v, row, &m).expect_err("invalid message accepted"),
            other => panic!("{case}: unexpected frame result {other:?}"),
        };
        assert_eq!(error.code, Code::ProtocolViolation, "{case}");
        assert_eq!(row["error"], error.code as u64, "{case}");
    }
}
