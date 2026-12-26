//! Focused STPT peer. Share QUIC, generic CBOR and primitive keys, but no
//! production STPT framing, message definitions, negotiation or state machine.
use super::{UnparsedPublicKey, UserKey, signature};
use crate::cbor::{self, Value, Value::*};
use quinn::{Connection, RecvStream, SendStream};

tokio::task_local! {
    pub static SHORT_IDLE: ();
}

pub fn map(fields: Vec<(u64, Value)>) -> Value {
    Map(fields.into_iter().map(|(k, v)| (Uint(k), v)).collect())
}
pub fn field(body: &Value, k: u64) -> &Value {
    &body
        .as_map()
        .unwrap()
        .iter()
        .find(|(key, _)| *key == Uint(k))
        .expect("required field")
        .1
}
pub async fn send(s: &mut SendStream, kind: u64, fields: Vec<(u64, Value)>) {
    let bytes = cbor::encode(&Array(vec![Uint(kind), map(fields)]));
    let n = bytes.len();
    assert!(n < 16384);
    if n < 64 {
        s.write_all(&[n as u8]).await.unwrap()
    } else {
        s.write_all(&((n as u16) | 0x4000).to_be_bytes())
            .await
            .unwrap()
    }
    s.write_all(&bytes).await.unwrap();
}
pub async fn read(r: &mut RecvStream, kind: u64) -> Value {
    let mut prefix = [0; 8];
    r.read_exact(&mut prefix[..1]).await.unwrap();
    let len = 1usize << (prefix[0] >> 6);
    prefix[0] &= 63;
    if len > 1 {
        r.read_exact(&mut prefix[1..len]).await.unwrap();
    }
    let n = prefix[..len]
        .iter()
        .fold(0u64, |v, b| (v << 8) | u64::from(*b));
    assert!((1..=65535).contains(&n));
    let mut bytes = vec![0; n as usize];
    r.read_exact(&mut bytes).await.unwrap();
    let Array(mut parts) = cbor::decode(&bytes).unwrap() else {
        panic!("expected frame")
    };
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0], Uint(kind));
    parts.pop().unwrap()
}
fn proof(conn: &Connection, account: &str, der: &[u8]) -> Vec<u8> {
    let mut binding = [0; 32];
    conn.export_keying_material(&mut binding, b"EXPORTER-STPT-user-auth", b"")
        .unwrap();
    cbor::encode(&Array(vec![
        Text("STPT user authentication".into()),
        Bytes(binding.to_vec()),
        Uint(4),
        Text(account.into()),
        Bytes(der.to_vec()),
    ]))
}
pub async fn client(conn: &Connection, key: &UserKey, account: &str) -> (SendStream, RecvStream) {
    client_version(conn, key, account, 1).await
}

pub async fn client_version(
    conn: &Connection,
    key: &UserKey,
    account: &str,
    version: u64,
) -> (SendStream, RecvStream) {
    let (mut s, mut r) = conn.open_bi().await.unwrap();
    assert_eq!(s.id().index(), 0);
    send(&mut s, 1, vec![(0, Array(vec![Uint(version)]))]).await;
    let hello = read(&mut r, 2).await;
    assert_eq!(field(&hello, 0), &Uint(version));
    assert!(field(&hello, 3).as_array().unwrap().contains(&Uint(4)));
    let der = key.public_key().as_spki().to_vec();
    let mut sig = vec![0; 3309];
    key.pair
        .sign(&proof(conn, account, &der), &mut sig)
        .unwrap();
    send(
        &mut s,
        4,
        vec![
            (0, Uint(4)),
            (1, Text(account.into())),
            (2, Bytes(der)),
            (3, Bytes(sig)),
        ],
    )
    .await;
    assert_eq!(field(&read(&mut r, 5).await, 0), &Bool(true));
    (s, r)
}
pub async fn server(conn: &Connection, der: &[u8]) -> (SendStream, RecvStream) {
    server_version(conn, der, 1).await
}

pub async fn server_version(
    conn: &Connection,
    der: &[u8],
    version: u64,
) -> (SendStream, RecvStream) {
    server_checked(conn, der, version, |_| vec![]).await
}

pub async fn server_checked(
    conn: &Connection,
    der: &[u8],
    version: u64,
    reply_fields: impl FnOnce(&Value) -> Vec<(u64, Value)>,
) -> (SendStream, RecvStream) {
    let (mut s, mut r) = conn.accept_bi().await.unwrap();
    assert_eq!(s.id().index(), 0);
    let offer = read(&mut r, 1).await;
    let mut fields = vec![(0, Uint(version)), (3, Array(vec![Uint(4)]))];
    fields.extend(reply_fields(&offer));
    assert!(
        field(&offer, 0)
            .as_array()
            .unwrap()
            .contains(&Uint(version))
    );
    send(&mut s, 2, fields).await;
    let req = read(&mut r, 4).await;
    assert_eq!(field(&req, 0), &Uint(4));
    assert_eq!(field(&req, 1), &Text("alice".into()));
    assert_eq!(field(&req, 2), &Bytes(der.to_vec()));
    let Bytes(sig) = field(&req, 3) else {
        panic!("expected signature")
    };
    UnparsedPublicKey::new(&signature::ML_DSA_65, &der[22..])
        .verify(&proof(conn, "alice", der), sig)
        .unwrap();
    send(&mut s, 5, vec![(0, Bool(true))]).await;
    conn.set_max_concurrent_bi_streams(2u32.into());
    (s, r)
}

// PL009 / T08. One Connection per type, including an unassigned type.
pub fn inactive_types() -> impl Iterator<Item = (u64, u64)> {
    [
        (1, 0x4000..=0x4007),
        (2, 0x4010..=0x4017),
        (3, 0x4018..=0x401a),
        (4, 0x4020..=0x4022),
        (5, 0x4030..=0x4030),
        (6, 0x4040..=0x4040),
        (0, 0x4fff..=0x4fff),
    ]
    .into_iter()
    .flat_map(|(id, types)| types.map(move |kind| (id, kind)))
}

pub fn profiles(id: u64) -> Vec<(u64, Value)> {
    let files = map(vec![(0, Uint(1)), (1, Uint(1))]);
    match id {
        1 | 2 => vec![(id, files)],
        3 => vec![(2, files), (3, Uint(1))],
        4 => vec![(
            4,
            map(vec![
                (0, Uint(1)),
                (1, Uint(1)),
                (2, Uint(1)),
                (3, Array(vec![Uint(3)])),
            ]),
        )],
        5 => vec![(5, Uint(1))],
        6 => vec![(6, Bool(true))],
        _ => unreachable!(),
    }
}
