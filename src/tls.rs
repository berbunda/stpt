//! TLS 1.3 profile of a Connection (PROTOCOL.md §6.2–§6.5, §9.1).
//!
//! Server credentials are profile-bound ML-DSA raw keys or organizational certificates.
//! User authentication follows TLS. Early data and session resumption are disabled.

use std::sync::{Arc, Mutex};

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs as provider};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};

use crate::identity::{Fingerprint, PublicKey, ServerAlgorithm, ServerKey};

/// ALPN token (§6.3).
pub const ALPN: &[u8] = b"stpt";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportProfile {
    #[default]
    Baseline,
    Enhanced,
}

impl TransportProfile {
    pub fn algorithm(self) -> ServerAlgorithm {
        match self {
            Self::Baseline => ServerAlgorithm::MlDsa65,
            Self::Enhanced => ServerAlgorithm::MlDsa87,
        }
    }

    pub(crate) fn provider(self) -> Arc<CryptoProvider> {
        use provider::cipher_suite;
        let group = match self {
            Self::Baseline => provider::kx_group::X25519MLKEM768,
            Self::Enhanced => provider::kx_group::SECP384R1MLKEM1024,
        };
        Arc::new(CryptoProvider {
            cipher_suites: vec![
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ],
            kx_groups: vec![group],
            ..provider::default_provider()
        })
    }
}

pub(crate) fn crypto_provider() -> Arc<CryptoProvider> {
    TransportProfile::Baseline.provider()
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

/// Presents the configured Server identity.
#[derive(Debug)]
struct ServerIdentity {
    certified: Arc<CertifiedKey>,
    raw: bool,
}

impl ResolvesServerCert for ServerIdentity {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.certified
            .key
            .choose_scheme(hello.signature_schemes())?;
        Some(self.certified.clone())
    }

    fn only_raw_public_keys(&self) -> bool {
        self.raw
    }
}

/// TLS configuration of the Client; `check` decides whether the Server key is trusted.
pub fn client_config(check: Arc<ServerKeyCheck>) -> ClientConfig {
    client_config_with(crypto_provider(), check)
}

pub(crate) fn client_config_with(
    provider: Arc<CryptoProvider>,
    check: Arc<ServerKeyCheck>,
) -> ClientConfig {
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
    pub(crate) scheme: SignatureScheme,
    outcome: Mutex<Option<(PublicKey, Verdict)>>,
}

impl ServerKeyCheck {
    pub fn new(expected: Expected) -> Arc<Self> {
        Self::for_profile(expected, TransportProfile::Baseline)
    }

    pub fn for_profile(expected: Expected, profile: TransportProfile) -> Arc<Self> {
        Arc::new(Self {
            expected,
            scheme: profile.algorithm().scheme(),
            authority: None,
            outcome: Mutex::new(None),
        })
    }

    pub fn for_ca(
        authority: Arc<crate::pki::Authority>,
        fingerprint: Option<Fingerprint>,
        profile: TransportProfile,
    ) -> Arc<Self> {
        Arc::new(Self {
            authority: Some(authority),
            expected: Expected {
                stored: None,
                fingerprint,
            },
            scheme: profile.algorithm().scheme(),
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
            if key.server_algorithm().map(ServerAlgorithm::scheme) != Some(self.scheme) {
                return rejected();
            }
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
        if presented.server_algorithm().map(ServerAlgorithm::scheme) != Some(self.scheme) {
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
        vec![self.scheme]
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
        let ok = handshake(client_config(check.clone()), server_config(key)).is_ok();
        (ok, check.outcome())
    }

    #[test]
    fn required_ml_dsa_rejects_even_a_matching_ed25519_fingerprint() {
        let key =
            PublicKey::from_base64("MCowBQYDK2VwAyEAk9YxouLpNL+A/ZjwtDwMeKhGGVbPOnq2vhNQXSwd7Q4=")
                .unwrap();
        let expected = Expected {
            stored: None,
            fingerprint: Some(key.fingerprint()),
        };
        let check = ServerKeyCheck::new(expected);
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
            let mut input = buf.as_slice();
            while !input.is_empty() {
                assert!(s.read_tls(&mut input).unwrap() > 0);
                s.process_new_packets()?;
            }
            buf.clear();
            s.write_tls(&mut buf).unwrap();
            let mut input = buf.as_slice();
            while !input.is_empty() {
                assert!(c.read_tls(&mut input).unwrap() > 0);
                c.process_new_packets()?;
            }
            assert!(
                !c.is_handshaking() && !s.is_handshaking() || c.wants_write() || s.wants_write(),
                "stalled TLS handshake"
            );
        }
        Ok((c, s))
    }

    #[test]
    fn profile() {
        let key = ServerKey::generate();
        let (c, s) = handshake(
            client_config(trusting(key.public_key())),
            server_config(&key),
        )
        .unwrap();
        assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(c.alpn_protocol(), Some(ALPN));
        assert_eq!(s.alpn_protocol(), Some(ALPN));
        let group = c.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(group, rustls::NamedGroup::X25519MLKEM768);
        assert_eq!(
            c.negotiated_cipher_suite().unwrap().suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
    }

    #[test]
    fn transport_groups_and_suites() {
        use provider::cipher_suite::*;
        for (profile, id) in [
            (TransportProfile::Baseline, 0x11ec_u16),
            (TransportProfile::Enhanced, 0x11ed),
        ] {
            let key = ServerKey::generate_for(profile.algorithm());
            let provider = profile.provider();
            assert_eq!(provider.kx_groups.len(), 1);
            assert_eq!(provider.cipher_suites.len(), 2);
            for suite in [
                TLS13_AES_256_GCM_SHA384,
                TLS13_CHACHA20_POLY1305_SHA256,
                TLS13_AES_128_GCM_SHA256,
            ] {
                let mut client = provider.clone();
                Arc::make_mut(&mut client).cipher_suites = vec![suite];
                let result = handshake(
                    client_config_with(
                        client,
                        ServerKeyCheck::for_profile(
                            Expected {
                                stored: Some(key.public_key()),
                                fingerprint: None,
                            },
                            profile,
                        ),
                    ),
                    server_config_with(provider.clone(), &key),
                );
                if suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 {
                    assert!(result.is_err());
                } else {
                    let (c, _) = result.unwrap();
                    assert_eq!(
                        u16::from(c.negotiated_key_exchange_group().unwrap().name()),
                        id
                    );
                    assert_eq!(c.negotiated_cipher_suite().unwrap().suite(), suite.suite());
                }
            }
        }
    }

    #[test]
    fn client_without_hybrid_is_rejected() {
        let key = ServerKey::generate();
        let provider = CryptoProvider {
            kx_groups: vec![provider::kx_group::X25519],
            ..(*crypto_provider()).clone()
        };
        let client = client_config_with(Arc::new(provider), trusting(key.public_key()));
        assert!(matches!(
            handshake(client, server_config(&key)),
            Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoKxGroupsInCommon
            ))
        ));
    }

    #[test]
    fn other_key_is_rejected() {
        let key = ServerKey::generate();
        let other = ServerKey::generate();
        assert_ne!(key.public_key(), other.public_key());
        let err = handshake(
            client_config(trusting(other.public_key())),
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
        let mut client = client_config(trusting(key.public_key()));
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
