//! TLS 1.3 profile of a Connection (PROTOCOL.md §6.2–§6.5, §9.1).
//!
//! Server credentials are raw Ed25519/ML-DSA-65 keys or organizational Ed25519 certificates.
//! User authentication follows TLS. Early data and session resumption are disabled.

use std::sync::{Arc, Mutex};

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs as provider};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, NamedGroup, ServerConfig, SignatureScheme};

use crate::identity::{Fingerprint, PublicKey, ServerKey};

/// ALPN token (§6.3).
pub const ALPN: &[u8] = b"stpt";

/// Cipher suites and key exchange groups of §6.2, in order of preference.
pub(crate) fn crypto_provider() -> Arc<CryptoProvider> {
    use provider::{cipher_suite, kx_group};
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            cipher_suite::TLS13_AES_256_GCM_SHA384,
        ],
        kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519],
        ..provider::default_provider()
    })
}

/// TLS configuration of the Server.
pub fn server_config(key: &ServerKey) -> ServerConfig {
    server_config_with(crypto_provider(), key)
}

pub(crate) fn server_config_with(provider: Arc<CryptoProvider>, key: &ServerKey) -> ServerConfig {
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("provider supports TLS 1.3")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(ServerIdentity {
            certified: key.certified(),
            raw: !key.x509,
        }));
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config
}

/// Presents the Server key, but only to a Client whose key exchange preference
/// lets the Server select X25519MLKEM768 whenever the Client supports it (§6.2).
/// rustls selects the first supported group in the Client's order and has no option
/// to override it, so the handshake is aborted instead.
#[derive(Debug)]
struct ServerIdentity {
    certified: Arc<CertifiedKey>,
    raw: bool,
}

impl ResolvesServerCert for ServerIdentity {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if !hybrid_selected(client_hello.named_groups().unwrap_or_default()) {
            tracing::debug!("TLS: Client supports X25519MLKEM768 but prefers X25519");
            return None;
        }
        Some(self.certified.clone())
    }

    fn only_raw_public_keys(&self) -> bool {
        self.raw
    }
}

/// Whether choosing the first group of the Client that the Server supports yields
/// X25519MLKEM768 if the Client offers it.
fn hybrid_selected(client_groups: &[NamedGroup]) -> bool {
    let position = |group| client_groups.iter().position(|g| *g == group);
    match (
        position(NamedGroup::X25519MLKEM768),
        position(NamedGroup::X25519),
    ) {
        (Some(hybrid), Some(classic)) => hybrid < classic,
        _ => true,
    }
}

/// TLS configuration of the Client; `check` decides whether the Server key is trusted.
pub fn client_config(check: Arc<ServerKeyCheck>, require_hybrid: bool) -> ClientConfig {
    let mut provider = crypto_provider();
    if require_hybrid {
        Arc::make_mut(&mut provider).kx_groups = vec![provider::kx_group::X25519MLKEM768];
    }
    client_config_with(provider, check)
}

fn client_config_with(provider: Arc<CryptoProvider>, check: Arc<ServerKeyCheck>) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("provider supports TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(check)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    config
}

/// What the Client knows of the Server key before the handshake (§9.3).
#[derive(Debug, Clone, Default)]
pub struct Expected {
    /// Key of the trust store entry for the Server address.
    pub stored: Option<PublicKey>,
    /// Fingerprint supplied out of band.
    pub fingerprint: Option<Fingerprint>,
}

/// Decision on the key the Server presented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Equal to the stored key and to the given fingerprint, whichever are known.
    Trusted,
    /// No stored key and no fingerprint: first contact, the user decides.
    Unknown,
    /// Differs from the stored key.
    Changed { stored: PublicKey },
    /// Does not match the given fingerprint.
    Mismatch { expected: Fingerprint },
}

/// Verifies the raw Server key (§9.3) or the configured organizational chain (§9.6). The handshake goes on only if the key is trusted; otherwise it is aborted
/// and [`ServerKeyCheck::outcome`] tells why, so the Client can report it.
#[derive(Debug)]
pub struct ServerKeyCheck {
    authority: Option<Arc<crate::pki::Authority>>,
    expected: Expected,
    require_ml_dsa_65: bool,
    outcome: Mutex<Option<(PublicKey, Verdict)>>,
}

impl ServerKeyCheck {
    pub fn new(expected: Expected) -> Arc<Self> {
        Self::with_policy(expected, false)
    }

    pub fn with_policy(expected: Expected, required: bool) -> Arc<Self> {
        let require_ml_dsa_65 = required
            || expected
                .stored
                .as_ref()
                .is_some_and(PublicKey::is_ml_dsa_65);
        Arc::new(Self {
            expected,
            require_ml_dsa_65,
            authority: None,
            outcome: Mutex::new(None),
        })
    }

    pub fn for_ca(
        authority: Arc<crate::pki::Authority>,
        fingerprint: Option<Fingerprint>,
    ) -> Arc<Self> {
        Arc::new(Self {
            authority: Some(authority),
            expected: Expected {
                stored: None,
                fingerprint,
            },
            require_ml_dsa_65: false,
            outcome: Mutex::new(None),
        })
    }

    /// The presented key and the verdict on it; `None` before the Server presented one.
    pub fn outcome(&self) -> Option<(PublicKey, Verdict)> {
        self.outcome.lock().expect("not poisoned").clone()
    }

    fn verdict(&self, presented: &PublicKey) -> Verdict {
        if let Some(stored) = &self.expected.stored
            && stored != presented
        {
            return Verdict::Changed {
                stored: stored.clone(),
            };
        }
        if let Some(expected) = self.expected.fingerprint
            && expected != presented.fingerprint()
        {
            return Verdict::Mismatch { expected };
        }
        if self.expected.stored.is_none() && self.expected.fingerprint.is_none() {
            return Verdict::Unknown;
        }
        Verdict::Trusted
    }
}

impl ServerCertVerifier for ServerKeyCheck {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let rejected = || {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        };
        if let Some(ca) = &self.authority {
            let verified = ca
                .verify(end_entity, intermediates, Some(server_name), now)
                .map_err(|_| {
                    rustls::Error::InvalidCertificate(
                        rustls::CertificateError::ApplicationVerificationFailure,
                    )
                })?;
            let key = verified.key;
            let verdict = if let Some(expected) = self.expected.fingerprint
                && expected != key.fingerprint()
            {
                Verdict::Mismatch { expected }
            } else {
                Verdict::Trusted
            };
            let trusted = verdict == Verdict::Trusted;
            *self.outcome.lock().expect("not poisoned") = Some((key, verdict));
            return if trusted {
                Ok(ServerCertVerified::assertion())
            } else {
                rejected()
            };
        }
        if !intermediates.is_empty() {
            return rejected();
        }
        let presented = PublicKey::from_spki(end_entity.as_ref());
        if !presented.is_ml_dsa_65()
            && (self.require_ml_dsa_65 || crate::auth::ed25519_raw(&presented).is_none())
        {
            return rejected();
        }
        let verdict = self.verdict(&presented);
        let trusted = verdict == Verdict::Trusted;
        *self.outcome.lock().expect("not poisoned") = Some((presented, verdict));
        if trusted {
            Ok(ServerCertVerified::assertion())
        } else {
            rejected()
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls13RequiredForQuic,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if !self.supported_verify_schemes().contains(&dss.scheme) {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
            ));
        }
        if self.authority.is_some() {
            return rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &crypto_provider().signature_verification_algorithms,
            );
        }
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        if self.authority.is_some() {
            vec![SignatureScheme::ED25519]
        } else if self.require_ml_dsa_65 {
            vec![SignatureScheme::ML_DSA_65]
        } else {
            vec![SignatureScheme::ML_DSA_65, SignatureScheme::ED25519]
        }
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.authority.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConnection, ServerConnection};

    fn trusting(key: PublicKey) -> Arc<ServerKeyCheck> {
        ServerKeyCheck::new(Expected {
            stored: Some(key),
            fingerprint: None,
        })
    }

    /// Handshake with a Client expecting `expected`; returns the outcome of its check.
    fn check(expected: Expected, key: &ServerKey) -> (bool, Option<(PublicKey, Verdict)>) {
        let check = ServerKeyCheck::new(expected);
        let ok = handshake(client_config(check.clone(), false), server_config(key)).is_ok();
        (ok, check.outcome())
    }

    #[test]
    fn required_ml_dsa_rejects_even_a_matching_ed25519_fingerprint() {
        let key = ServerKey::generate().public_key();
        let expected = Expected {
            stored: None,
            fingerprint: Some(key.fingerprint()),
        };
        let check = ServerKeyCheck::with_policy(expected, true);
        assert_eq!(
            check.supported_verify_schemes(),
            [SignatureScheme::ML_DSA_65]
        );
        let result = check.verify_server_cert(
            &CertificateDer::from(key.as_spki()),
            &[],
            &ServerName::try_from("server.example").unwrap(),
            &[],
            UnixTime::now(),
        );
        assert!(matches!(result, Err(rustls::Error::InvalidCertificate(_))));
        assert!(check.outcome().is_none());
    }

    #[test]
    fn verdicts() {
        let key = ServerKey::generate();
        let presented = key.public_key();
        let other = ServerKey::generate().public_key();
        let verdict = |stored: Option<&PublicKey>, fingerprint: Option<Fingerprint>| {
            let expected = Expected {
                stored: stored.cloned(),
                fingerprint,
            };
            let (ok, outcome) = check(expected, &key);
            let (seen, verdict) = outcome.unwrap();
            assert_eq!(seen, presented);
            assert_eq!(ok, verdict == Verdict::Trusted);
            verdict
        };
        let fp = Some(presented.fingerprint());
        let other_fp = Some(other.fingerprint());

        assert_eq!(verdict(None, None), Verdict::Unknown);
        assert_eq!(verdict(Some(&presented), None), Verdict::Trusted);
        assert_eq!(verdict(None, fp), Verdict::Trusted);
        assert_eq!(verdict(Some(&presented), fp), Verdict::Trusted);
        assert_eq!(
            verdict(Some(&other), None),
            Verdict::Changed {
                stored: other.clone()
            }
        );
        assert_eq!(
            verdict(None, other_fp),
            Verdict::Mismatch {
                expected: other.fingerprint()
            }
        );
        // A changed key is reported as such even with a matching fingerprint.
        assert!(matches!(verdict(Some(&other), fp), Verdict::Changed { .. }));
        assert!(matches!(
            verdict(Some(&presented), other_fp),
            Verdict::Mismatch { .. }
        ));
    }

    /// Runs a TLS handshake in memory (TLS over TCP framing, same configuration).
    fn handshake(
        client: ClientConfig,
        server: ServerConfig,
    ) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
        let name = ServerName::try_from("server.example").unwrap();
        let mut c = ClientConnection::new(Arc::new(client), name)?;
        let mut s = ServerConnection::new(Arc::new(server))?;
        while c.is_handshaking() || s.is_handshaking() {
            let mut buf = Vec::new();
            c.write_tls(&mut buf).unwrap();
            s.read_tls(&mut buf.as_slice()).unwrap();
            s.process_new_packets()?;
            let mut buf = Vec::new();
            s.write_tls(&mut buf).unwrap();
            if buf.is_empty() && !c.wants_write() {
                break;
            }
            c.read_tls(&mut buf.as_slice()).unwrap();
            c.process_new_packets()?;
        }
        Ok((c, s))
    }

    #[test]
    fn profile() {
        let key = ServerKey::generate();
        let (c, s) = handshake(
            client_config(trusting(key.public_key()), false),
            server_config(&key),
        )
        .unwrap();
        assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(c.alpn_protocol(), Some(ALPN));
        assert_eq!(s.alpn_protocol(), Some(ALPN));
        let group = c.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(group, NamedGroup::X25519MLKEM768);
        assert_eq!(
            c.negotiated_cipher_suite().unwrap().suite(),
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
        );
    }

    #[test]
    fn hybrid_preference() {
        use NamedGroup::*;
        assert!(hybrid_selected(&[X25519MLKEM768, X25519]));
        assert!(hybrid_selected(&[secp256r1, X25519MLKEM768, X25519]));
        assert!(hybrid_selected(&[X25519]));
        assert!(hybrid_selected(&[X25519MLKEM768]));
        assert!(!hybrid_selected(&[X25519, X25519MLKEM768]));
    }

    #[test]
    fn client_preferring_x25519_over_hybrid_is_rejected() {
        let key = ServerKey::generate();
        let mut groups = crypto_provider().kx_groups.clone();
        groups.reverse();
        let provider = CryptoProvider {
            kx_groups: groups,
            ..(*crypto_provider()).clone()
        };
        let client = client_config_with(Arc::new(provider), trusting(key.public_key()));
        assert!(handshake(client, server_config(&key)).is_err());
    }

    #[test]
    fn client_without_hybrid_gets_x25519() {
        let key = ServerKey::generate();
        let provider = CryptoProvider {
            kx_groups: vec![provider::kx_group::X25519],
            ..(*crypto_provider()).clone()
        };
        let client = client_config_with(Arc::new(provider), trusting(key.public_key()));
        let (c, _) = handshake(client, server_config(&key)).unwrap();
        let group = c.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(group, NamedGroup::X25519);
    }

    #[test]
    fn other_key_is_rejected() {
        let key = ServerKey::generate();
        let other = ServerKey::generate();
        assert_ne!(key.public_key(), other.public_key());
        let err = handshake(
            client_config(trusting(other.public_key()), false),
            server_config(&key),
        )
        .unwrap_err();
        assert!(
            matches!(err, rustls::Error::InvalidCertificate(_)),
            "{err:?}"
        );
    }

    #[test]
    fn other_alpn_is_rejected() {
        let key = ServerKey::generate();
        let mut client = client_config(trusting(key.public_key()), false);
        client.alpn_protocols = vec![b"h3".to_vec()];
        let err = handshake(client, server_config(&key)).unwrap_err();
        assert_eq!(err, rustls::Error::NoApplicationProtocol);
    }

    #[test]
    fn x509_client_cannot_connect() {
        let key = ServerKey::generate();
        let client = ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        assert!(handshake(client, server_config(&key)).is_err());
    }
}
