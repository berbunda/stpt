//! Client-side CTAP2 enrollment and assertions through Yubico's libfido2 tools.
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::auth::{self, AuthRequest, FIDO_RP, FIDO2};
use crate::cbor::{self, Value};
use crate::error::Error;
use crate::identity::{self, PublicKey};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid FIDO2 credential or provider response",
    )
}

fn blob(text: &str) -> io::Result<Vec<u8>> {
    STANDARD.decode(text).map_err(|_| invalid())
}

fn device_arg(device: &str) -> io::Result<&str> {
    if device.is_empty() || device.starts_with('-') || device.chars().any(char::is_control) {
        return Err(io::Error::other("invalid FIDO2 device path"));
    }
    Ok(device)
}

async fn tool(name: &str, args: &[&str], input: &str) -> io::Result<String> {
    let dir = std::env::var_os("STPT_FIDO2_TOOLS").map(PathBuf::from);
    #[cfg(unix)]
    let dir = dir.or_else(|| Some(PathBuf::from("/usr/bin")));
    let dir = dir.filter(|p| p.is_absolute()).ok_or_else(|| {
        io::Error::other("set STPT_FIDO2_TOOLS to the absolute libfido2 tools directory")
    })?;
    let executable = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let mut child = tokio::process::Command::new(&executable)
        .args(args)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::other(format!("{}: {e}", executable.display())))?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    tokio::time::timeout(Duration::from_secs(45), async {
        let write = async move { stdin.write_all(input.as_bytes()).await };
        let read = async move {
            let mut out = Vec::new();
            stdout.take(65537).read_to_end(&mut out).await?;
            if out.len() > 65536 {
                return Err(invalid());
            }
            String::from_utf8(out).map_err(|_| invalid())
        };
        let (_, out) = tokio::try_join!(write, read)?;
        if !child.wait().await?.success() {
            return Err(io::Error::other(format!("{name} refused or was cancelled")));
        }
        Ok(out)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "FIDO2 operation timed out"))?
}

pub struct Credential {
    device: String,
    handle: String,
    pub public: PublicKey,
}

impl Credential {
    fn from_verified(device: &str, record: &str) -> io::Result<Self> {
        let lines: Vec<_> = record.lines().collect();
        let [
            handle,
            "-----BEGIN PUBLIC KEY-----",
            spki,
            "-----END PUBLIC KEY-----",
        ] = lines.as_slice()
        else {
            return Err(invalid());
        };
        if !(1..=1024).contains(&blob(handle)?.len()) {
            return Err(invalid());
        }
        let public = PublicKey::from_base64(spki)
            .filter(|k| auth::ed25519_raw(k).is_some())
            .ok_or_else(invalid)?;
        Ok(Self {
            device: device_arg(device)?.into(),
            handle: handle.to_string(),
            public,
        })
    }

    pub fn load(path: &Path, device: &str) -> Result<Self, Error> {
        let mut text = String::new();
        identity::open_private(path)
            .map_err(Error::UserKey)?
            .take(4097)
            .read_to_string(&mut text)
            .map_err(Error::Fido)?;
        if text.len() > 4096 {
            return Err(Error::Fido(invalid()));
        }
        Self::from_verified(device, &text).map_err(Error::Fido)
    }

    pub async fn enroll(path: &Path, device: &str) -> Result<PublicKey, Error> {
        if path.try_exists().map_err(Error::Fido)? {
            return Err(Error::Fido(io::ErrorKind::AlreadyExists.into()));
        }
        let mut random = [0; 64];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| Error::Fido(io::Error::other("random generator failed")))?;
        let challenge = STANDARD.encode(&random[..32]);
        let user = STANDARD.encode(&random[32..]);
        let input = format!("{challenge}\n{FIDO_RP}\nstpt\n{user}\n");
        let made = tool(
            "fido2-cred",
            &["-M", device_arg(device).map_err(Error::Fido)?, "eddsa"],
            &input,
        )
        .await
        .map_err(Error::Fido)?;
        let fields: Vec<_> = made.lines().collect();
        if fields.len() < 6 || fields[0] != challenge || fields[1] != FIDO_RP {
            return Err(Error::Fido(invalid()));
        }
        let verified = tool("fido2-cred", &["-V", "eddsa"], &made)
            .await
            .map_err(Error::Fido)?;
        let credential = Self::from_verified(device, &verified).map_err(Error::Fido)?;
        if credential.handle != fields[4] {
            return Err(Error::Fido(invalid()));
        }
        identity::write_private(path, verified.as_bytes()).map_err(Error::UserKey)?;
        Ok(credential.public)
    }

    pub async fn assertion(&self, exporter: &[u8; 32], account: &str) -> io::Result<AuthRequest> {
        let key = auth::ed25519_raw(&self.public).ok_or_else(invalid)?;
        let hash = STANDARD.encode(digest(
            &SHA256,
            &auth::signed_data(exporter, FIDO2, account, &key),
        ));
        let input = format!("{hash}\n{FIDO_RP}\n{}\n", self.handle);
        let reply = tool("fido2-assert", &["-G", "-p", &self.device], &input).await?;
        let fields: Vec<_> = reply.lines().collect();
        let [challenge, rp, encoded, signature] = fields.as_slice() else {
            return Err(invalid());
        };
        if *challenge != hash || *rp != FIDO_RP {
            return Err(invalid());
        }
        let Value::Bytes(data) = cbor::decode(&blob(encoded)?).map_err(|_| invalid())? else {
            return Err(invalid());
        };
        let request = AuthRequest {
            method: FIDO2,
            account: account.into(),
            key,
            signature: blob(signature)?.try_into().map_err(|_| invalid())?,
            chain: Vec::new(),
            authenticator: Some(data.try_into().map_err(|_| invalid())?),
        };
        if !request.signature_valid(exporter) {
            return Err(invalid());
        }
        Ok(request)
    }
}
