//! Server Identity (PROTOCOL.md §9): key pair, public key, fingerprint, key file.

use std::fmt;
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, SHA256_OUTPUT_LEN, digest};
#[cfg(test)]
use aws_lc_rs::rand::SystemRandom;
#[cfg(test)]
use aws_lc_rs::signature::Ed25519KeyPair;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use rustls::SignatureScheme;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;

/// Server or user public key: DER-encoded SubjectPublicKeyInfo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    pub fn from_spki(der: &[u8]) -> Self {
        Self(der.to_vec())
    }

    pub fn as_spki(&self) -> &[u8] {
        &self.0
    }

    /// SHA-256 over the SubjectPublicKeyInfo (§9.2).
    pub fn fingerprint(&self) -> Fingerprint {
        let hash = digest(&SHA256, &self.0);
        Fingerprint(hash.as_ref().try_into().expect("SHA-256 output length"))
    }

    /// Base64 of the SubjectPublicKeyInfo, with padding (trust store).
    pub fn to_base64(&self) -> String {
        STANDARD.encode(&self.0)
    }

    pub fn from_base64(text: &str) -> Option<Self> {
        STANDARD.decode(text).ok().map(Self)
    }
}

/// Fingerprint of a public key; text form `SHA256:<base64 without padding>` (§9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint(pub(crate) [u8; SHA256_OUTPUT_LEN]);

const FINGERPRINT_PREFIX: &str = "SHA256:";

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{FINGERPRINT_PREFIX}{}", STANDARD_NO_PAD.encode(self.0))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FingerprintError;

impl fmt::Display for FingerprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected the full fingerprint SHA256:<43 base64 characters>")
    }
}

impl std::error::Error for FingerprintError {}

impl FromStr for Fingerprint {
    type Err = FingerprintError;

    /// Accepts only the full text form: a prefix of a fingerprint is never enough (§9.2).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let encoded = s.strip_prefix(FINGERPRINT_PREFIX).ok_or(FingerprintError)?;
        let hash = STANDARD_NO_PAD
            .decode(encoded)
            .map_err(|_| FingerprintError)?;
        Ok(Self(hash.try_into().map_err(|_| FingerprintError)?))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
pub enum ServerAlgorithm {
    #[default]
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
}

impl ServerAlgorithm {
    pub fn scheme(self) -> SignatureScheme {
        match self {
            Self::MlDsa65 => SignatureScheme::ML_DSA_65,
            Self::MlDsa87 => SignatureScheme::ML_DSA_87,
        }
    }

    pub fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    fn generate(self) -> Result<PrivatePkcs8KeyDer<'static>, aws_lc_rs::error::Unspecified> {
        use aws_lc_rs::signature::{ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair};
        let algorithm = match self {
            Self::MlDsa65 => &ML_DSA_65_SIGNING,
            Self::MlDsa87 => &ML_DSA_87_SIGNING,
        };
        let der = PqdsaKeyPair::generate(algorithm)?.to_pkcs8v1()?;
        Ok(PrivatePkcs8KeyDer::from(der.as_ref().to_vec()))
    }
}

impl PublicKey {
    /// Canonical RFC 9881 DER, absent parameters and zero unused bits.
    pub fn server_algorithm(&self) -> Option<ServerAlgorithm> {
        const ML65: &[u8] = &[
            0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0,
        ];
        const ML87: &[u8] = &[
            0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x03, 0x13, 0x03, 0x82, 0x0a, 0x21, 0,
        ];
        match self.0.len() {
            1974 if self.0.starts_with(ML65) => Some(ServerAlgorithm::MlDsa65),
            2614 if self.0.starts_with(ML87) => Some(ServerAlgorithm::MlDsa87),
            _ => None,
        }
    }
}

/// Key pair of a Server Identity (§9.1).
pub struct ServerKey {
    pub(crate) x509: bool,
    certified: Arc<CertifiedKey>,
}

#[derive(Debug)]
pub enum KeyFileError {
    Io {
        path: PathBuf,
        source: io::Error,
    },
    /// Readable by group or others (Unix).
    #[cfg_attr(not(unix), expect(dead_code, reason = "checked on Unix only"))]
    Permissions {
        path: PathBuf,
        mode: u32,
    },
    Format {
        path: PathBuf,
        reason: String,
    },
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Permissions { path, mode } => write!(
                f,
                "{}: permissions {mode:03o} are too open, the key must be accessible \
                 by its owner only (chmod 600)",
                path.display()
            ),
            Self::Format { path, reason } => write!(f, "{}: {reason}", path.display()),
        }
    }
}

impl std::error::Error for KeyFileError {}

impl ServerKey {
    /// Ephemeral baseline identity for the private transport.
    pub fn generate() -> Self {
        Self::generate_for(ServerAlgorithm::MlDsa65)
    }

    pub fn generate_for(algorithm: ServerAlgorithm) -> Self {
        Self::from_pkcs8(algorithm.generate().expect("ML-DSA key generation"))
            .expect("valid generated key")
    }

    /// Reads the key file at `path`, or creates it with a new key if it does not
    /// exist. Returns the key and whether it was created.
    pub fn load_or_create(
        path: &Path,
        algorithm: ServerAlgorithm,
    ) -> Result<(Self, bool), KeyFileError> {
        let (key, created) = match load(path) {
            Err(KeyFileError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                match create_private_key(path, algorithm) {
                    Ok(der) => Ok((
                        Self::from_pkcs8(der).map_err(|reason| KeyFileError::Format {
                            path: path.into(),
                            reason,
                        })?,
                        true,
                    )),
                    // Another Server process created it meanwhile.
                    Err(KeyFileError::Io { source, .. })
                        if source.kind() == io::ErrorKind::AlreadyExists =>
                    {
                        Ok((load(path)?, false))
                    }
                    Err(e) => Err(e),
                }
            }
            other => other.map(|key| (key, false)),
        }?;
        if key.public_key().server_algorithm() != Some(algorithm) {
            return Err(KeyFileError::Format {
                path: path.into(),
                reason:
                    "Server key conflicts with transport_profile; provision a fresh identity_key"
                        .into(),
            });
        }
        Ok((key, created))
    }

    fn from_pkcs8(der: PrivatePkcs8KeyDer<'static>) -> Result<Self, String> {
        let signing = crate::tls::crypto_provider()
            .key_provider
            .load_private_key(der.into())
            .map_err(|e| format!("invalid private key: {e}"))?;
        if signing
            .choose_scheme(&[SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87])
            .is_none()
        {
            return Err("expected ML-DSA-65 or ML-DSA-87".to_owned());
        }
        let spki = signing
            .public_key()
            .ok_or("Server key has no public encoding")?;
        let certified = CertifiedKey::new(vec![CertificateDer::from(spki.to_vec())], signing);
        Ok(Self {
            certified: Arc::new(certified),
            x509: false,
        })
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(
            self.certified
                .key
                .public_key()
                .expect("validated signing key")
                .to_vec(),
        )
    }

    pub fn with_chain(mut self, path: &Path) -> io::Result<Self> {
        let chain = crate::pki::chain(path)?;
        if crate::pki::leaf_key(&chain[0])? != self.public_key() {
            return Err(io::Error::other(
                "certificate does not match Server identity key",
            ));
        }
        self.certified = Arc::new(CertifiedKey::new(chain, self.certified.key.clone()));
        self.x509 = true;
        Ok(self)
    }

    pub(crate) fn from_signer(spki: Vec<u8>, signer: Arc<dyn rustls::sign::SigningKey>) -> Self {
        Self {
            certified: Arc::new(CertifiedKey::new(vec![CertificateDer::from(spki)], signer)),
            x509: false,
        }
    }

    pub(crate) fn certified(&self) -> Arc<CertifiedKey> {
        self.certified.clone()
    }
}

#[cfg(test)]
pub fn create_user_key(path: &Path) -> Result<PrivatePkcs8KeyDer<'static>, KeyFileError> {
    let der = generate_pkcs8();
    write_private(path, to_pem(der.secret_pkcs8_der()).as_bytes())?;
    Ok(der)
}

#[cfg(test)]
fn generate_pkcs8() -> PrivatePkcs8KeyDer<'static> {
    let pkcs8 =
        Ed25519KeyPair::generate_pkcs8v1(&SystemRandom::new()).expect("Ed25519 key generation");
    PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())
}

pub(crate) fn load(path: &Path) -> Result<ServerKey, KeyFileError> {
    let der = read_private_key(path)?;
    ServerKey::from_pkcs8(der).map_err(|reason| KeyFileError::Format {
        path: path.to_owned(),
        reason,
    })
}

/// Reads a PEM PKCS#8 private key file (Server or user key); on Unix it must not be
/// accessible by group or others.
pub fn read_private_key(path: &Path) -> Result<PrivatePkcs8KeyDer<'static>, KeyFileError> {
    let file = open_private(path)?;
    let mut pem = Vec::new();
    file.take(65537)
        .read_to_end(&mut pem)
        .map_err(|source| KeyFileError::Io {
            path: path.to_owned(),
            source,
        })?;
    if pem.len() > 65536 {
        return Err(KeyFileError::Format {
            path: path.to_owned(),
            reason: "oversized key file".into(),
        });
    }
    PrivatePkcs8KeyDer::from_pem_slice(&pem).map_err(|e| KeyFileError::Format {
        path: path.to_owned(),
        reason: format!("expected a PEM PKCS#8 private key: {e}"),
    })
}

pub fn open_private(path: &Path) -> Result<File, KeyFileError> {
    let io_error = |source| KeyFileError::Io {
        path: path.to_owned(),
        source,
    };
    #[cfg(unix)]
    let file = File::open(path).map_err(io_error)?;
    #[cfg(windows)]
    let file = crate::windows_security::open_read(path).map_err(io_error)?;
    check_permissions(&file, path)?;
    Ok(file)
}

#[cfg(unix)]
fn check_permissions(file: &File, path: &Path) -> Result<(), KeyFileError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = file
        .metadata()
        .map_err(|source| KeyFileError::Io {
            path: path.to_owned(),
            source,
        })?
        .permissions()
        .mode()
        & 0o777;
    if mode & 0o077 != 0 {
        return Err(KeyFileError::Permissions {
            path: path.to_owned(),
            mode,
        });
    }
    Ok(())
}

#[cfg(windows)]
fn check_permissions(file: &File, path: &Path) -> Result<(), KeyFileError> {
    crate::windows_security::check_handle(file, true).map_err(|source| KeyFileError::Io {
        path: path.to_owned(),
        source,
    })
}

/// Creates the key file with a new key, readable by its owner only; never replaces
/// an existing file.
pub fn create_private_key(
    path: &Path,
    algorithm: ServerAlgorithm,
) -> Result<PrivatePkcs8KeyDer<'static>, KeyFileError> {
    let der = algorithm.generate().map_err(|_| KeyFileError::Format {
        path: path.into(),
        reason: "ML-DSA key generation failed".into(),
    })?;
    write_private(path, to_pem(der.secret_pkcs8_der()).as_bytes())?;
    Ok(der)
}

pub fn write_private(path: &Path, contents: &[u8]) -> Result<(), KeyFileError> {
    let io_error = |source| KeyFileError::Io {
        path: path.to_owned(),
        source,
    };
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(io_error)?;
    }

    #[cfg(not(windows))]
    let mut options = {
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        o
    };
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    #[cfg(not(windows))]
    let mut file = options.open(path).map_err(io_error)?;
    #[cfg(windows)]
    let mut file = crate::windows_security::create_private(path).map_err(io_error)?;
    file.write_all(contents).map_err(io_error)?;
    file.sync_all().map_err(io_error)
}

/// PEM encoding of a PKCS#8 private key (RFC 7468).
pub(crate) fn to_pem(der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    pem
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("stpt-identity-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn fingerprint_text_form() {
        // §9.2 example: SHA-256 of the empty input.
        let empty = PublicKey::from_spki(b"");
        assert_eq!(
            empty.fingerprint().to_string(),
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
        );
        let fp = empty.fingerprint();
        assert_eq!(fp.to_string().parse(), Ok(fp));
    }

    #[test]
    fn fingerprint_must_be_complete() {
        let full = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
        for bad in [
            "",
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
            "SHA256:47DEQpj8HBSa",
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFUA",
            "sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFV",
        ] {
            assert_eq!(bad.parse::<Fingerprint>(), Err(FingerprintError), "{bad}");
        }
        assert!(full.parse::<Fingerprint>().is_ok());
    }

    #[test]
    fn public_key_base64_round_trip() {
        let key = ServerKey::generate().public_key();
        assert_eq!(PublicKey::from_base64(&key.to_base64()), Some(key));
        assert_eq!(PublicKey::from_base64("not base64!"), None);
    }

    #[test]
    fn key_file_is_created_once_and_reused() {
        let dir = temp_dir("create");
        let path = dir.join("sub").join("server_key");
        let (first, created) = ServerKey::load_or_create(&path, ServerAlgorithm::MlDsa65).unwrap();
        assert!(created);
        let (second, created) = ServerKey::load_or_create(&path, ServerAlgorithm::MlDsa65).unwrap();
        assert!(!created);
        assert_eq!(first.public_key(), second.public_key());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("-----BEGIN PRIVATE KEY-----\n"), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn incompatible_server_keys_are_never_replaced() {
        let dir = temp_dir("incompatible");
        fs::create_dir_all(&dir).unwrap();
        let legacy = dir.join("legacy");
        create_user_key(&legacy).unwrap();
        let enhanced = dir.join("enhanced");
        ServerKey::load_or_create(&enhanced, ServerAlgorithm::MlDsa87).unwrap();
        for path in [legacy, enhanced] {
            let original = fs::read(&path).unwrap();
            assert!(matches!(
                ServerKey::load_or_create(&path, ServerAlgorithm::MlDsa65),
                Err(KeyFileError::Format { .. })
            ));
            assert!(fs::read(path).unwrap() == original);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_key_files_are_errors() {
        let dir = temp_dir("invalid");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server_key");
        fs::write(&path, "garbage").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            ServerKey::load_or_create(&path, ServerAlgorithm::MlDsa65),
            Err(KeyFileError::Format { .. })
        ));
        // A PKCS#8 key of another algorithm: ECDSA P-256.
        let ecdsa = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &SystemRandom::new(),
        )
        .unwrap();
        fs::write(&path, to_pem(ecdsa.as_ref())).unwrap();
        let err = ServerKey::load_or_create(&path, ServerAlgorithm::MlDsa65)
            .err()
            .unwrap();
        assert!(
            err.to_string().ends_with("expected ML-DSA-65 or ML-DSA-87"),
            "{err}"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn key_file_readable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("perm");
        let path = dir.join("server_key");
        ServerKey::load_or_create(&path, ServerAlgorithm::MlDsa65).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = ServerKey::load_or_create(&path, ServerAlgorithm::MlDsa65)
            .err()
            .unwrap();
        assert!(matches!(err, KeyFileError::Permissions { mode: 0o644, .. }));
        fs::remove_dir_all(dir).unwrap();
    }
}
