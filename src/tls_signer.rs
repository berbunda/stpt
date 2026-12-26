//! TLS 1.3 CertificateVerify only. No private-key serialization or generic signing operation.
use crate::{
    config::{self, ServerConfig},
    error::Error,
    identity::{PublicKey, ServerAlgorithm, ServerKey},
};
use rustls::{
    SignatureAlgorithm, SignatureScheme,
    pki_types::SubjectPublicKeyInfoDer,
    sign::{Signer, SigningKey},
};
use std::{
    io,
    path::Path,
    process::ExitCode,
    sync::{Arc, mpsc},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as native;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as native;

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    endpoint: String,
    signer_account: String,
    transport_account: String,
}

const QUEUE_SIZE: usize = 16;
const DEADLINE: Duration = Duration::from_secs(3);
const PREFIX: &[u8] = b"TLS 1.3, server CertificateVerify\0";
const PUBLIC: u8 = 0;
const MAX_REPLY: usize = 4627; // Maximum ML-DSA-87 signature size.

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
// Separate OS accounts can have different default configuration directories.
fn key_path(cfg: &ServerConfig) -> io::Result<&Path> {
    cfg.identity_key
        .as_deref()
        .filter(|path| path.is_absolute())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "tls_signer requires an absolute identity_key",
            )
        })
}
fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}
fn endpoint(c: &Config) -> io::Result<String> {
    if c.signer_account == c.transport_account
        || c.endpoint.is_empty()
        || c.endpoint.len() > 64
        || !c
            .endpoint
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(invalid());
    }
    Ok(format!("stpt.tls.{}", c.endpoint))
}
fn transcript(hash: &[u8]) -> Vec<u8> {
    let mut message = vec![0x20; 64];
    message.extend_from_slice(PREFIX);
    message.extend_from_slice(hash);
    message
}
fn digest(message: &[u8]) -> Option<&[u8]> {
    message
        .strip_prefix(&[0x20; 64])?
        .strip_prefix(PREFIX)
        .filter(|h| matches!(h.len(), 32 | 48))
}
async fn serve_one(
    mut pipe: impl AsyncRead + AsyncWrite + Unpin,
    key: &ServerKey,
    algo: ServerAlgorithm,
) -> io::Result<()> {
    let reply = match pipe.read_u8().await? {
        PUBLIC => key.public_key().as_spki().to_vec(),
        n @ (32 | 48) => {
            let mut hash = vec![0; n as usize];
            pipe.read_exact(&mut hash).await?;
            key.certified()
                .key
                .choose_scheme(&[algo.scheme()])
                .ok_or_else(invalid)?
                .sign(&transcript(&hash))
                .map_err(io::Error::other)?
        }
        _ => return Err(invalid()),
    };
    pipe.write_u16(reply.len() as u16).await?;
    pipe.write_all(&reply).await?;
    pipe.flush().await?;
    if pipe.read_u8().await? != 1 {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn run(path: Option<&Path>, fingerprint: bool) -> Result<ExitCode, Error> {
    let (cfg, _) = config::load_server(path)?;
    let settings = cfg
        .tls_signer
        .as_ref()
        .ok_or_else(|| Error::Certificate(io::Error::other("missing tls_signer configuration")))?;
    native::check_identity(settings, true).map_err(Error::Certificate)?;
    key_path(&cfg).map_err(Error::Certificate)?;
    let key = crate::server::server_key(&cfg)?;
    if fingerprint {
        println!("{}", key.public_key().fingerprint());
        return Ok(ExitCode::SUCCESS);
    }
    runtime()
        .map_err(Error::Certificate)?
        .block_on(native::serve(
            settings,
            &key,
            cfg.signature_algorithm().map_err(Error::Certificate)?,
        ))
        .map_err(Error::Certificate)?;
    Ok(ExitCode::SUCCESS)
}

async fn exchange(
    c: &Config,
    request: &[u8],
    #[cfg(target_os = "linux")] peer_uid: u32,
) -> io::Result<Vec<u8>> {
    let mut pipe = native::connect(
        c,
        #[cfg(target_os = "linux")]
        peer_uid,
    )
    .await?;
    pipe.write_all(request).await?;
    let n = pipe.read_u16().await? as usize;
    if !(1..=MAX_REPLY).contains(&n) {
        return Err(invalid());
    }
    let mut reply = vec![0; n];
    pipe.read_exact(&mut reply).await?;
    pipe.write_u8(1).await?;
    pipe.flush().await?;
    Ok(reply)
}
#[derive(Debug)]
struct Job {
    expires: std::time::Instant,
    request: Vec<u8>,
    reply: mpsc::Sender<io::Result<Vec<u8>>>,
}
#[derive(Clone, Debug)]
struct Remote {
    queue: mpsc::SyncSender<Job>,
    spki: Vec<u8>,
    algo: ServerAlgorithm,
}
impl Job {
    fn execute(
        &self,
        rt: &tokio::runtime::Runtime,
        work: impl Future<Output = io::Result<Vec<u8>>>,
    ) {
        // Queue time consumes the caller's budget. Never start stale IPC.
        let result = rt.block_on(async {
            if std::time::Instant::now() >= self.expires {
                return Err(io::ErrorKind::TimedOut.into());
            }
            tokio::time::timeout_at(self.expires.into(), work).await?
        });
        let _ = self.reply.send(result);
    }
}
impl Remote {
    fn call(&self, request: Vec<u8>) -> io::Result<Vec<u8>> {
        let expires = std::time::Instant::now() + DEADLINE;
        let (reply, rx) = mpsc::channel();
        self.queue
            .try_send(Job {
                expires,
                request,
                reply,
            })
            .map_err(|_| io::Error::other("TLS signer unavailable or busy"))?;
        rx.recv_timeout(expires.saturating_duration_since(std::time::Instant::now()))
            .map_err(|_| io::Error::other("TLS signer deadline"))?
    }
}
impl SigningKey for Remote {
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki.as_slice().into())
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.algo.scheme())
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
}
impl Signer for Remote {
    fn scheme(&self) -> SignatureScheme {
        self.algo.scheme()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let h = digest(message).ok_or_else(|| {
            rustls::Error::General("invalid server CertificateVerify transcript".into())
        })?;
        let mut request = vec![h.len() as u8];
        request.extend_from_slice(h);
        let signature = self
            .call(request)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        if signature.len() != self.algo.signature_len() {
            return Err(rustls::Error::General(
                "invalid TLS signer reply length".into(),
            ));
        }
        Ok(signature)
    }
}

pub(crate) fn transport_key(
    settings: &Config,
    cfg: &ServerConfig,
    _public_child: bool,
) -> io::Result<ServerKey> {
    native::check_identity(settings, false)?;
    let path = key_path(cfg)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.access_mode(windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA);
    }
    match options.open(path) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {}
        Err(e) => return Err(e),
        Ok(_) => return Err(io::Error::other("QUIC transport can read the Server key")),
    }
    let remote = signing_worker(settings, cfg.signature_algorithm()?, _public_child)?;
    let key = ServerKey::from_signer(remote.spki.clone(), Arc::new(remote));
    match &cfg.certificate_chain {
        Some(path) => key.with_chain(path),
        None => Ok(key),
    }
}

fn signing_worker(
    settings: &Config,
    algo: ServerAlgorithm,
    _public_child: bool,
) -> io::Result<Remote> {
    // rustls invokes Signer synchronously, including on Tokio runtime threads.
    let rt = runtime()?;
    let (queue, jobs) = mpsc::sync_channel::<Job>(QUEUE_SIZE);
    let c = settings.clone();
    #[cfg(target_os = "linux")]
    let peer_uid = linux::uid(&c.signer_account)?.as_raw();
    std::thread::Builder::new()
        .name("stpt-tls-signing".into())
        .spawn(move || {
            #[cfg(target_os = "linux")]
            if _public_child && crate::transport_process::sandbox::install(true).is_err() {
                return;
            }
            while let Ok(job) = jobs.recv() {
                job.execute(
                    &rt,
                    exchange(
                        &c,
                        &job.request,
                        #[cfg(target_os = "linux")]
                        peer_uid,
                    ),
                );
            }
        })?;
    let mut remote = Remote {
        queue,
        spki: Vec::new(),
        algo,
    };
    remote.spki = remote.call(vec![PUBLIC])?;
    let pk = PublicKey::from_spki(&remote.spki);
    if pk.server_algorithm() != Some(remote.algo) {
        return Err(invalid());
    }
    Ok(remote)
}

#[cfg(test)]
pub(crate) mod ipc_tests;

#[test]
fn rl003_signer_saturation() {
    let rt = runtime().unwrap();
    let (queue, jobs) = mpsc::sync_channel::<Job>(QUEUE_SIZE);
    let remote = Remote {
        queue,
        spki: Vec::new(),
        algo: ServerAlgorithm::default(),
    };
    let (started, ready) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let active = jobs.recv().unwrap();
        active.execute(&rt, async {
            started.send(()).unwrap();
            std::future::pending().await
        });
        for _ in 0..QUEUE_SIZE {
            jobs.recv()
                .unwrap()
                .execute(&rt, async { panic!("expired request reached IPC") });
        }
        for algo in [ServerAlgorithm::MlDsa65, ServerAlgorithm::MlDsa87] {
            let key = ServerKey::generate_for(algo);
            let fresh = jobs.recv().unwrap();
            fresh.execute(&rt, async {
                let (mut client, server) = tokio::io::duplex(128);
                let read = async {
                    client.write_all(&fresh.request).await?;
                    let mut signature = vec![0; client.read_u16().await? as usize];
                    client.read_exact(&mut signature).await?;
                    client.write_u8(1).await?;
                    Ok(signature)
                };
                let (signature, ()) = tokio::try_join!(read, serve_one(server, &key, algo))?;
                Ok(signature)
            });
        }
    });
    let (reply, rx) = mpsc::channel();
    let expires = std::time::Instant::now() + Duration::from_millis(500);
    for i in 0..=QUEUE_SIZE {
        remote
            .queue
            .try_send(Job {
                expires,
                request: vec![PUBLIC],
                reply: reply.clone(),
            })
            .unwrap();
        if i == 0 {
            ready.recv_timeout(DEADLINE).unwrap();
        }
    }
    assert!(
        remote
            .call(vec![PUBLIC])
            .unwrap_err()
            .to_string()
            .contains("busy")
    );
    for _ in 0..=QUEUE_SIZE {
        assert_eq!(
            rx.recv_timeout(DEADLINE).unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
    for (algo, n) in [
        (ServerAlgorithm::MlDsa65, 32),
        (ServerAlgorithm::MlDsa87, 48),
    ] {
        let reply = remote.call(vec![n; n as usize + 1]).unwrap();
        assert_eq!(reply.len(), algo.signature_len());
    }
    worker.join().unwrap();
}
