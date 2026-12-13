//! PI006 certificate profiles. webpki validates paths, names, signatures and revocation.
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use crate::identity::PublicKey;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use x509_parser::prelude::*;

pub const MAX_CHAIN_BYTES: usize = 48 * 1024;
pub const MAX_CERTS: usize = 4;
type Cert = CertificateDer<'static>;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Checks locally provisioned policy on the same handle used to read it.
// Set once, before the dedicated authorization process reads any administrator policy.
#[cfg(unix)]
pub(crate) static DEDICATED_READER: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(unix)]
pub(crate) fn trusted_policy_uid(uid: u32) -> bool {
    uid == 0
        || (!DEDICATED_READER.load(std::sync::atomic::Ordering::Relaxed)
            && uid == nix::unistd::geteuid().as_raw())
}
pub fn check_policy(file: &File) -> io::Result<()> {
    #[cfg(windows)]
    {
        crate::windows_security::check_handle(file, false)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.mode() & 0o022 != 0 || !trusted_policy_uid(meta.uid()) {
            return Err(invalid("unsafe trust policy owner or permissions"));
        }
        Ok(())
    }
}

fn read_file(path: &Path, limit: usize, trusted: bool) -> io::Result<Vec<u8>> {
    #[cfg(windows)]
    let file = if trusted {
        crate::windows_security::open_read(path)?
    } else {
        File::open(path)?
    };
    #[cfg(unix)]
    let file = File::open(path)?;
    if trusted {
        check_policy(&file)?;
    }
    if !file.metadata()?.is_file() {
        return Err(invalid("expected a regular PEM file"));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid("oversized PEM file"));
    }
    Ok(bytes)
}

fn pem(bytes: &[u8]) -> io::Result<Vec<Pem>> {
    Pem::iter_from_buffer(bytes)
        .map(|p| p.map_err(|_| invalid("invalid PEM")))
        .collect()
}

pub fn chain(path: &Path) -> io::Result<Vec<Cert>> {
    let mut certs = Vec::new();
    for item in pem(&read_file(path, 72 * 1024, false)?)? {
        if item.label != "CERTIFICATE" {
            return Err(invalid("expected certificate chain PEM"));
        }
        certs.push(CertificateDer::from(item.contents));
    }
    if certs.is_empty()
        || certs.len() > MAX_CERTS
        || certs.iter().map(|c| c.len()).sum::<usize>() > MAX_CHAIN_BYTES
    {
        return Err(invalid(
            "certificate chain exceeds profile limits or is empty",
        ));
    }
    Ok(certs)
}

fn certificate(der: &[u8]) -> io::Result<X509Certificate<'_>> {
    let (rest, cert) =
        parse_x509_certificate(der).map_err(|_| invalid("invalid X.509 certificate"))?;
    if !rest.is_empty() {
        return Err(invalid("trailing certificate bytes"));
    }
    Ok(cert)
}

pub fn leaf_key(leaf: &[u8]) -> io::Result<PublicKey> {
    let cert = certificate(leaf)?;
    let key = PublicKey::from_spki(cert.public_key().raw);
    if crate::auth::user_algorithm(&key).is_none() {
        return Err(invalid("unsupported leaf key"));
    }
    Ok(key)
}

pub struct Verified {
    pub key: PublicKey,
    pub uri: Option<String>,
    /// Earliest notAfter or nextUpdate on the verified path (Unix seconds).
    pub until: i64,
}

#[derive(Debug)]
struct Crl {
    issuer: Vec<u8>,
    start: i64,
    end: i64,
    list: webpki::CertRevocationList<'static>,
}

#[derive(Debug)]
pub struct Authority {
    digest: [u8; 32],
    root: Cert,
    lists: Vec<Crl>,
}

impl Authority {
    pub fn load(path: &Path) -> io::Result<std::sync::Arc<Self>> {
        Self::load_cached(path, None)
    }

    pub fn load_cached(
        path: &Path,
        previous: Option<&std::sync::Arc<Self>>,
    ) -> io::Result<std::sync::Arc<Self>> {
        let bytes = read_file(path, 8 * 1024 * 1024, true)?;
        let digest: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes)
            .as_ref()
            .try_into()
            .expect("SHA-256 length");
        if let Some(previous) = previous
            && previous.digest == digest
        {
            return Ok(previous.clone());
        }
        let mut root = None;
        let mut lists = Vec::new();
        let mut issuers = std::collections::HashSet::new();
        for item in pem(&bytes)? {
            match item.label.as_str() {
                "CERTIFICATE" if root.is_none() => {
                    let cert = certificate(&item.contents)?;
                    if !cert.is_ca()
                        || cert
                            .key_usage()
                            .map_err(|_| invalid("invalid CA key usage"))?
                            .is_some_and(|u| !u.value.key_cert_sign() || !u.value.crl_sign())
                    {
                        return Err(invalid("CA requires CA:TRUE, keyCertSign and cRLSign"));
                    }
                    root = Some(CertificateDer::from(item.contents));
                }
                "X509 CRL" => {
                    let (rest, list) =
                        parse_x509_crl(&item.contents).map_err(|_| invalid("invalid CRL"))?;
                    if !rest.is_empty() || !issuers.insert(list.issuer().as_raw().to_vec()) {
                        return Err(invalid("trailing bytes or duplicate CRL issuer"));
                    }
                    let issuer = list.issuer().as_raw().to_vec();
                    let start = list.last_update().timestamp();
                    let end = list
                        .next_update()
                        .ok_or_else(|| invalid("CRL requires nextUpdate"))?
                        .timestamp();
                    let list = webpki::OwnedCertRevocationList::from_der(&item.contents)
                        .map_err(|_| invalid("unsupported CRL"))?;
                    if end <= start {
                        return Err(invalid("invalid CRL validity interval"));
                    }
                    lists.push(Crl {
                        issuer,
                        start,
                        end,
                        list: list.into(),
                    });
                }
                _ => {
                    return Err(invalid(
                        "expected one CA certificate and direct issuer CRLs",
                    ));
                }
            }
        }
        if lists.is_empty() {
            return Err(invalid("CA bundle requires a CRL"));
        }
        Ok(std::sync::Arc::new(Self {
            digest,
            root: root.ok_or_else(|| invalid("missing CA certificate"))?,
            lists,
        }))
    }

    pub fn same_anchor(&self, other: &Self) -> bool {
        self.root == other.root
    }

    pub fn check_crl_dates(&self, now: UnixTime) -> io::Result<()> {
        let now = i64::try_from(now.as_secs()).map_err(|_| invalid("invalid time"))?;
        if self
            .lists
            .iter()
            .any(|crl| now < crl.start || now >= crl.end)
        {
            return Err(invalid(
                "CA bundle contains a CRL outside its validity interval",
            ));
        }
        Ok(())
    }

    /// The identity, principal and renewal deadline of the validated chain.
    pub fn verify(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: Option<&ServerName<'_>>,
        now: UnixTime,
    ) -> io::Result<Verified> {
        let bad = || invalid("certificate does not satisfy CA policy");
        if intermediates.len() >= MAX_CERTS
            || leaf.len() + intermediates.iter().map(|c| c.len()).sum::<usize>() > MAX_CHAIN_BYTES
            || leaf == &self.root
            || intermediates.contains(&self.root)
        {
            return Err(bad());
        }
        for intermediate in intermediates {
            let ca = certificate(intermediate)?;
            if ca
                .key_usage()
                .map_err(|_| bad())?
                .is_some_and(|u| !u.value.key_cert_sign() || !u.value.crl_sign())
            {
                return Err(bad());
            }
        }
        let cert = certificate(leaf)?;
        let key = leaf_key(leaf)?;
        if name.is_some() && key.server_algorithm().is_none() {
            return Err(invalid("certificate key does not match the requested role"));
        }
        let eku = cert
            .extended_key_usage()
            .map_err(|_| bad())?
            .ok_or_else(bad)?;
        if cert.is_ca()
            || !cert
                .key_usage()
                .map_err(|_| bad())?
                .is_some_and(|u| u.value.digital_signature())
            || !(if name.is_some() {
                eku.value.server_auth
            } else {
                eku.value.client_auth
            })
        {
            return Err(bad());
        }
        let time = i64::try_from(now.as_secs()).map_err(|_| bad())?;
        let current: Vec<_> = self
            .lists
            .iter()
            .filter(|crl| crl.start <= time && time < crl.end)
            .map(|crl| &crl.list)
            .collect();
        let revocation = webpki::RevocationOptionsBuilder::new(&current)
            .map_err(|_| bad())?
            .with_expiration_policy(webpki::ExpirationPolicy::Enforce)
            .build();
        let anchor = [webpki::anchor_from_trusted_cert(&self.root).map_err(|_| bad())?];
        let ee = webpki::EndEntityCert::try_from(leaf).map_err(|_| bad())?;
        let usage = if name.is_some() {
            webpki::KeyUsage::server_auth()
        } else {
            webpki::KeyUsage::client_auth()
        };
        let path = ee
            .verify_for_usage(
                crate::tls::crypto_provider()
                    .signature_verification_algorithms
                    .all,
                &anchor,
                intermediates,
                now,
                usage,
                Some(revocation),
                None,
            )
            .map_err(|error| {
                io::Error::other(format!("certificate path or revocation: {error:?}"))
            })?;
        if !path
            .intermediate_certificates()
            .map(|c| c.der())
            .eq(intermediates.iter().cloned())
        {
            return Err(bad());
        }
        let mut until = cert.validity().not_after.timestamp();
        for der in std::iter::once(leaf).chain(intermediates) {
            let member = certificate(der)?;
            let crl = self
                .lists
                .iter()
                .find(|crl| crl.issuer == member.issuer().as_raw())
                .ok_or_else(bad)?;
            until = until
                .min(member.validity().not_after.timestamp())
                .min(crl.end);
        }
        if let Some(name) = name {
            ee.verify_is_valid_for_subject_name(name)
                .map_err(|_| invalid("certificate does not match the Server name or IP address"))?;
            return Ok(Verified {
                key,
                uri: None,
                until,
            });
        }
        let validity = cert.validity();
        if !(1..=86400)
            .contains(&(validity.not_after.timestamp() - validity.not_before.timestamp()))
        {
            return Err(bad());
        }
        let san = cert
            .subject_alternative_name()
            .map_err(|_| bad())?
            .ok_or_else(bad)?;
        let mut uris = san.value.general_names.iter().filter_map(|n| match n {
            GeneralName::URI(s) => Some(*s),
            _ => None,
        });
        let uri = uris.next().filter(|s| !s.is_empty()).ok_or_else(bad)?;
        if uris.next().is_some() {
            return Err(bad());
        }
        Ok(Verified {
            key,
            uri: Some(uri.to_owned()),
            until,
        })
    }
}
