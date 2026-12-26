//! RJ001 loopback prototype. Only this test executable exposes the three child roles.
#![allow(
    dead_code,
    unused_imports,
    reason = "shared source modules also contain libtest cases"
)]
#[path = "../src/auth.rs"]
mod auth;
#[path = "../src/cbor.rs"]
mod cbor;
#[cfg(any(windows, target_os = "linux"))]
mod common;
#[path = "../src/file_protocol.rs"]
mod file_protocol;
#[path = "../src/identity.rs"]
mod identity;
#[cfg(any(windows, target_os = "linux"))]
#[path = "binding_isolation/mod.rs"]
mod isolation;
#[cfg(any(windows, target_os = "linux"))]
#[path = "binding_isolation/live.rs"]
mod live;
#[path = "../src/pki.rs"]
mod pki;
#[path = "../src/quic.rs"]
mod quic;
#[path = "../src/tls.rs"]
mod tls;
#[cfg(windows)]
use common::windows_security;
#[path = "../src/wire.rs"]
mod wire;
mod hello {
    pub const AUTH_PUBLICKEY_ML_DSA: u64 = 4;
}
use cbor::Value;
use file_protocol::{read_ipc, write_ipc};
use rustls::{
    SignatureScheme,
    sign::{CertifiedKey, Signer, SigningKey},
};
use std::{
    collections::HashMap,
    io,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use wire::Message;

const REGISTER: u64 = 1;
const LOGIN: u64 = 2;
const PRINCIPAL: u64 = 3;
const RELEASE: u64 = 4;
const SIGN: u64 = 5;
const RESULT: u64 = 6;
const ACCOUNT: &str = "prototype-account";

fn msg(kind: u64, values: Vec<Value>) -> Message {
    Message::new(kind, (0..).zip(values).collect())
}
fn reply(value: Value) -> Message {
    msg(RESULT, vec![value])
}
fn bytes(m: &Message, field: u64) -> Option<&[u8]> {
    match m.field(field)? {
        Value::Bytes(b) => Some(b),
        _ => None,
    }
}

struct Peer {
    child: Child,
    input: Box<dyn io::Write + Send>,
    output: Box<dyn io::Read + Send>,
}
impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peer")
            .field("pid", &self.child.id())
            .finish()
    }
}
impl Peer {
    fn start(role: &str, args: &[&str]) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .arg(role)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        Self {
            input: Box::new(child.stdin.take().unwrap()),
            output: Box::new(child.stdout.take().unwrap()),
            child,
        }
    }
    fn receive(&mut self) -> Message {
        read_ipc(&mut self.output).unwrap().expect("child IPC EOF")
    }
    fn call(&mut self, m: &Message) -> Value {
        write_ipc(&mut self.input, m).unwrap();
        let r = self.receive();
        assert_eq!(r.kind, RESULT);
        r.field(0).unwrap().clone()
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// Only the signer process generates or holds the private Server key. Its only
// operation signs a SHA-256 Server CertificateVerify transcript for this profile.
fn certificate_verify_prefix() -> Vec<u8> {
    let mut prefix = vec![0x20; 64];
    prefix.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    prefix
}
fn signer_process() {
    let key = match std::env::args_os().nth(2) {
        Some(path) => {
            identity::ServerKey::load_or_create(
                std::path::Path::new(&path),
                identity::ServerAlgorithm::MlDsa65,
            )
            .unwrap()
            .0
        }
        None => identity::ServerKey::generate(),
    };
    let signer = key
        .certified()
        .key
        .choose_scheme(&[SignatureScheme::ML_DSA_65])
        .unwrap();
    let mut out = io::stdout().lock();
    write_ipc(
        &mut out,
        &reply(Value::Bytes(key.public_key().as_spki().to_vec())),
    )
    .unwrap();
    let mut input = io::stdin().lock();
    while let Some(m) = read_ipc(&mut input).unwrap() {
        let result = match (m.kind, bytes(&m, 0)) {
            (SIGN, Some(hash)) if m.body.len() == 1 && hash.len() == 32 => {
                let mut data = certificate_verify_prefix();
                data.extend_from_slice(hash);
                Value::Bytes(signer.sign(&data).unwrap())
            }
            _ => Value::Null,
        };
        write_ipc(&mut out, &reply(result)).unwrap();
    }
}
#[derive(Clone, Debug)]
struct RemoteSigner(Arc<Mutex<Peer>>);
impl SigningKey for RemoteSigner {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ML_DSA_65)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::Unknown(0)
    }
}
impl Signer for RemoteSigner {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ML_DSA_65
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let hash = data
            .strip_prefix(certificate_verify_prefix().as_slice())
            .filter(|h| h.len() == 32)
            .ok_or_else(|| rustls::Error::General("unexpected test handshake profile".into()))?;
        match self
            .0
            .lock()
            .unwrap()
            .call(&msg(SIGN, vec![Value::Bytes(hash.to_vec())]))
        {
            Value::Bytes(signature) => Ok(signature),
            _ => Err(rustls::Error::General("signer refused".into())),
        }
    }
}

struct Binding {
    exporter: [u8; 32],
    principal: Option<String>,
}

// The authority selects the binding when attaching the worker pipe. This
// dispatcher has neither the registration table nor a mutable binding.
fn worker_reply(binding: &Binding, m: &Message) -> Value {
    if m.kind == PRINCIPAL && m.body.is_empty() {
        binding.principal.clone().map_or(Value::Null, Value::Text)
    } else {
        Value::Null
    }
}
fn worker_process() {
    // Requests travel from the worker's stdout to the authority. No transport
    // endpoint or exporter is passed to this process.
    let mut output = io::stdout().lock();
    let mut input = io::stdin().lock();
    for request in [
        msg(REGISTER, vec![Value::Bytes(vec![0; 32])]),
        msg(PRINCIPAL, vec![Value::Uint(2)]),
        msg(PRINCIPAL, vec![]),
    ] {
        write_ipc(&mut output, &request).unwrap();
        let r = read_ipc(&mut input).unwrap().unwrap();
        let expected = if request.body.is_empty() {
            Value::Text(ACCOUNT.into())
        } else {
            Value::Null
        };
        assert_eq!((r.kind, r.field(0)), (RESULT, Some(&expected)));
    }
}
fn exercise_worker(binding: &Binding) {
    let mut worker = Peer::start("worker", &[]);
    while let Some(m) = read_ipc(&mut worker.output).unwrap() {
        write_ipc(&mut worker.input, &reply(worker_reply(binding, &m))).unwrap();
    }
    assert!(worker.child.wait().unwrap().success());
}

fn authority_process() {
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    // The supervisor provisions the public key at launch, outside transport IPC.
    let public = identity::PublicKey::from_base64(&std::env::args().nth(2).unwrap()).unwrap();
    let allowed = public.as_spki();
    let mut bindings = HashMap::<u64, Binding>::new();
    let mut next = 1;
    while let Some(m) = read_ipc(&mut input).unwrap() {
        let id = m.field(0).and_then(Value::as_uint);
        let result = match m.kind {
            REGISTER if m.body.len() == 1 && bindings.len() < 4 => {
                let Some(exporter) = bytes(&m, 0).and_then(|b| b.try_into().ok()) else {
                    write_ipc(&mut out, &reply(Value::Null)).unwrap();
                    continue;
                };
                let id = next;
                next += 1;
                bindings.insert(
                    id,
                    Binding {
                        exporter,
                        principal: None,
                    },
                );
                Value::Uint(id)
            }
            LOGIN if m.body.len() == 2 => {
                let accepted = id.and_then(|id| bindings.get_mut(&id)).is_some_and(|b| {
                    let Some(request) = bytes(&m, 1)
                        .and_then(|v| Message::decode(v).ok())
                        .filter(|m| m.kind == wire::AUTH_REQUEST)
                        .and_then(|m| auth::AuthRequest::from_message(&m).ok())
                    else {
                        return false;
                    };
                    if b.principal.is_some()
                        || request.method != hello::AUTH_PUBLICKEY_ML_DSA
                        || request.account != ACCOUNT
                        || request.key != allowed
                        || !request.signature_valid(&b.exporter)
                    {
                        return false;
                    }
                    b.principal = Some(request.account);
                    if std::env::args().nth(1).as_deref() == Some("authority") {
                        exercise_worker(b);
                    }
                    true
                });
                Value::Bool(accepted)
            }
            PRINCIPAL if m.body.len() == 1 => id
                .and_then(|id| bindings.get(&id))
                .and_then(|b| b.principal.clone())
                .map_or(Value::Null, Value::Text),
            RELEASE if m.body.len() == 1 => {
                Value::Bool(id.and_then(|id| bindings.remove(&id)).is_some())
            }
            _ => Value::Null,
        };
        write_ipc(&mut out, &reply(result)).unwrap();
    }
}

struct Registered {
    server: quinn::Connection,
    id: Value,
}
impl Registered {
    fn new(server: quinn::Connection, authority: &mut Peer) -> Self {
        let exporter = auth::exporter(&server).unwrap();
        let id = authority.call(&msg(REGISTER, vec![Value::Bytes(exporter.to_vec())]));
        assert!(id.as_uint().is_some());
        Self { server, id }
    }
    async fn exchange(
        &self,
        client: &quinn::Connection,
        authority: &mut Peer,
        payload: &[u8],
    ) -> bool {
        let (mut send, mut response) = client.open_bi().await.unwrap();
        send.write_all(payload).await.unwrap();
        send.finish().unwrap();
        let (mut result, mut recv) = self.server.accept_bi().await.unwrap();
        let received = wire::read_message(&mut recv, wire::DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        let value = authority.call(&msg(
            LOGIN,
            vec![self.id.clone(), Value::Bytes(received.encode())],
        ));
        let Value::Bool(accepted) = value else {
            panic!("invalid authority response")
        };
        wire::write_message(
            &mut result,
            &auth::result_message(accepted),
            wire::DEFAULT_MESSAGE_LIMIT,
        )
        .await
        .unwrap();
        result.finish().unwrap();
        let m = wire::read_message(&mut response, wire::DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        auth::result_from_message(&m).unwrap()
    }
    fn principal(&self, authority: &mut Peer) -> Value {
        authority.call(&msg(PRINCIPAL, vec![self.id.clone()]))
    }
}

async fn scenario() {
    #[cfg(any(windows, target_os = "linux"))]
    let isolated =
        (std::env::args().nth(1).as_deref() == Some("os-scenario")).then(isolation::Fixture::new);
    let signer_args = Vec::<&str>::new();
    #[cfg(any(windows, target_os = "linux"))]
    let key_path = isolated.as_ref().map(|f| f.key_path());
    #[cfg(any(windows, target_os = "linux"))]
    let signer_args = key_path
        .as_ref()
        .map(|path| vec![path.to_str().unwrap()])
        .unwrap_or(signer_args);
    let mut signer = Peer::start("signer", &signer_args);
    #[cfg(any(windows, target_os = "linux"))]
    let signer_pid = signer.child.id();
    let public = identity::PublicKey::from_spki(bytes(&signer.receive(), 0).unwrap());
    let key = CertifiedKey::new(
        vec![public.as_spki().to_vec().into()],
        Arc::new(RemoteSigner(Arc::new(Mutex::new(signer)))),
    );
    let mut provider = (*tls::crypto_provider()).clone();
    provider.cipher_suites.retain(|suite| {
        matches!(
            suite.suite(),
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                | rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
        )
    }); // Pin the SHA-256 handshake profile of the prototype signer.
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(Arc::new(key)),
        ));
    config.alpn_protocols = vec![tls::ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    let crypto = quic::server_crypto(config);
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    let clients = quic::client(addr).unwrap();
    let user = auth::UserKey::generate();
    let policy = user.public_key().to_base64();
    #[cfg(any(windows, target_os = "linux"))]
    let mut authority = match &isolated {
        Some(fixture) => fixture.authority(&policy),
        None => Peer::start("authority", &[&policy]),
    };
    #[cfg(not(any(windows, target_os = "linux")))]
    let mut authority = Peer::start("authority", &[&policy]);
    let connect = || async {
        let check = tls::ServerKeyCheck::new(tls::Expected {
            stored: Some(public.clone()),
            fingerprint: None,
        });
        let (c, s) = tokio::join!(quic::connect(&clients, addr, "localhost", check), async {
            quic::accept(endpoint.accept().await.unwrap()).await
        });
        (c.unwrap(), s.unwrap())
    };
    let (client_a, socket_a) = connect().await;
    let a = Registered::new(socket_a, &mut authority);
    let (client_b, socket_b) = connect().await;
    let b = Registered::new(socket_b, &mut authority);
    assert_ne!(a.id, b.id);
    let original = auth::exporter(&client_a).unwrap();
    assert!(original == auth::exporter(&a.server).unwrap());
    let other = auth::exporter(&client_b).unwrap();
    assert!(original != other && other == auth::exporter(&b.server).unwrap());
    let signed = wire::frame(&user.request(&original, ACCOUNT).to_message().encode());
    assert!(a.exchange(&client_a, &mut authority, &signed).await);
    assert!(!b.exchange(&client_b, &mut authority, &signed).await);
    assert_eq!(b.principal(&mut authority), Value::Null);
    assert!(
        b.exchange(
            &client_b,
            &mut authority,
            &wire::frame(&user.request(&other, ACCOUNT).to_message().encode())
        )
        .await
    );
    #[cfg(any(windows, target_os = "linux"))]
    if let Some(fixture) = &isolated {
        fixture.verify([&a, &b], &mut authority, signer_pid);
    }

    let old = a.server.remote_address();
    quic::rebind(&clients, addr).unwrap();
    // A prototype-only identity query on the migrated Connection.
    let (mut send, mut answer) = client_a.open_bi().await.unwrap();
    wire::write_message(
        &mut send,
        &msg(PRINCIPAL, vec![]),
        wire::DEFAULT_MESSAGE_LIMIT,
    )
    .await
    .unwrap();
    send.finish().unwrap();
    let (mut result, mut recv) = a.server.accept_bi().await.unwrap();
    let query = wire::read_message(&mut recv, wire::DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
        .unwrap();
    assert!(query.kind == PRINCIPAL && query.body.is_empty());
    while a.server.remote_address() == old {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        original == auth::exporter(&client_a).unwrap()
            && original == auth::exporter(&a.server).unwrap()
    );
    wire::write_message(
        &mut result,
        &reply(a.principal(&mut authority)),
        wire::DEFAULT_MESSAGE_LIMIT,
    )
    .await
    .unwrap();
    result.finish().unwrap();
    let answer = wire::read_message(&mut answer, wire::DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (answer.kind, answer.field(0)),
        (RESULT, Some(&Value::Text(ACCOUNT.into())))
    );
    assert_eq!(
        authority.call(&msg(RELEASE, vec![a.id.clone()])),
        Value::Bool(true)
    );
    assert_eq!(a.principal(&mut authority), Value::Null);
    assert_eq!(b.principal(&mut authority), Value::Text(ACCOUNT.into()));
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("signer") => signer_process(),
        Some("authority" | "os-authority") => authority_process(),
        Some("worker") => worker_process(),
        #[cfg(any(windows, target_os = "linux"))]
        Some("os-worker") => isolation::worker(),
        Some("scenario" | "os-scenario") => quic::runtime().unwrap().block_on(scenario()),
        #[cfg(any(windows, target_os = "linux"))]
        Some("os-isolation") => run_scenario("os-scenario"),
        #[cfg(not(any(windows, target_os = "linux")))]
        Some("os-isolation") => panic!("unsupported OS isolation test platform"),
        #[cfg(any(windows, target_os = "linux"))]
        Some("server-isolation") => quic::runtime().unwrap().block_on(async {
            tokio::time::timeout(Duration::from_secs(30), live::check())
                .await
                .unwrap()
        }),
        _ => {
            #[cfg(any(windows, target_os = "linux"))]
            run_scenario("server-isolation");
            run_scenario("scenario");
            #[cfg(windows)]
            run_scenario("os-scenario");
        }
    }
}

fn run_scenario(role: &str) {
    // A process deadline also covers blocking pipe operations in the TLS callback.
    let mut run = Command::new(std::env::current_exe().unwrap())
        .arg(role)
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if let Some(exit) = run.try_wait().unwrap() {
            assert!(exit.success(), "{role} {exit}");
            break;
        }
        if start.elapsed() > Duration::from_secs(30) {
            run.kill().unwrap();
            run.wait().unwrap();
            panic!("{role} timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    println!("RJ001: {role} passed");
}
