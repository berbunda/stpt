//! User authentication messages, channel binding and the user key
//! (PROTOCOL.md §12).

#[cfg(test)]
#[path = "pl006.rs"]
pub(crate) mod pl006;

use std::path::Path;

use aws_lc_rs::signature::{self, KeyPair, PqdsaKeyPair, UnparsedPublicKey};

use crate::cbor::{self, Value};
use crate::hello::AUTH_PUBLICKEY_ML_DSA;
use crate::identity::{self, KeyFileError, PublicKey};
use crate::wire::{AUTH_REQUEST, AUTH_RESULT, Code, Failure, Message};

/// Maximum length of an Account name in bytes (§13.4).
pub const MAX_ACCOUNT_LEN: usize = 256;

pub const CERTIFICATE: u64 = 5;

/// Context string of the signed data (§12.3).
const CONTEXT: &str = "STPT user authentication";

/// TLS exporter label of the channel binding (§12.3).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-STPT-user-auth";

/// Only canonical RFC 9881 keys are accepted. The OID is signed with the key.
pub fn user_algorithm(
    key: &PublicKey,
) -> Option<(&'static signature::PqdsaVerificationAlgorithm, usize)> {
    use identity::ServerAlgorithm;
    const ML44: &[u8] = &[
        0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x03, 0x11, 0x03, 0x82, 0x05, 0x21, 0,
    ];
    match key.server_algorithm() {
        Some(ServerAlgorithm::MlDsa65) => Some((&signature::ML_DSA_65, 3309)),
        Some(ServerAlgorithm::MlDsa87) => Some((&signature::ML_DSA_87, 4627)),
        None if key.as_spki().len() == 1334 && key.as_spki().starts_with(ML44) => {
            Some((&signature::ML_DSA_44, 2420))
        }
        None => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest {
    pub method: u64,
    pub account: String,
    pub key: Vec<u8>,
    pub signature: Vec<u8>,
    pub chain: Vec<rustls::pki_types::CertificateDer<'static>>,
}

impl AuthRequest {
    pub fn to_message(&self) -> Message {
        let mut message = Message::new(
            AUTH_REQUEST,
            vec![
                (0, Value::Uint(self.method)),
                (1, Value::Text(self.account.clone())),
                (2, Value::Bytes(self.key.to_vec())),
                (3, Value::Bytes(self.signature.to_vec())),
            ],
        );
        if !self.chain.is_empty() {
            message.body.push((
                Value::Uint(5),
                Value::Array(
                    self.chain
                        .iter()
                        .map(|c| Value::Bytes(c.to_vec()))
                        .collect(),
                ),
            ));
        }
        message
    }

    /// Checks the CDDL of §12.2 and the Account name limit of §13.4.
    pub fn from_message(message: &Message) -> Result<Self, Failure> {
        debug_assert_eq!(message.kind, AUTH_REQUEST);
        let method = message
            .field(0)
            .and_then(Value::as_uint)
            .ok_or_else(|| Failure::violation("AUTH_REQUEST: method missing or not a uint"))?;
        let Some(Value::Text(account)) = message.field(1) else {
            return Err(Failure::violation(
                "AUTH_REQUEST: Account missing or not a text string",
            ));
        };
        if account.len() > MAX_ACCOUNT_LEN {
            return Err(Failure::new(
                Code::LimitExceeded,
                format!("Account name of {} bytes", account.len()),
            ));
        }
        let bytes = |key, what: &str| match message.field(key) {
            Some(Value::Bytes(b)) => Ok(b.as_slice()),
            _ => Err(Failure::violation(format!(
                "AUTH_REQUEST: {what} missing or not a byte string"
            ))),
        };
        if !matches!(method, AUTH_PUBLICKEY_ML_DSA | CERTIFICATE) || message.field(4).is_some() {
            return Err(Failure::violation(
                "unsupported authentication method or field",
            ));
        }
        let key = bytes(2, "public key")?;
        let signature = bytes(3, "signature")?;
        if !matches!(key.len(), 1334 | 1974 | 2614)
            || user_algorithm(&PublicKey::from_spki(key))
                .is_none_or(|(_, len)| len != signature.len())
        {
            return Err(Failure::violation(
                "invalid ML-DSA SPKI or signature length",
            ));
        }
        let key = key.to_vec();
        let signature = signature.to_vec();
        let chain = match (method, message.field(5)) {
            (CERTIFICATE, Some(Value::Array(items)))
                if (1..=crate::pki::MAX_CERTS).contains(&items.len()) =>
            {
                let mut size = 0;
                let mut certs = Vec::new();
                for item in items {
                    let Value::Bytes(der) = item else {
                        return Err(Failure::violation("invalid certificate field"));
                    };
                    size += der.len();
                    if size > crate::pki::MAX_CHAIN_BYTES {
                        return Err(Failure::new(Code::LimitExceeded, "certificate chain"));
                    }
                    certs.push(rustls::pki_types::CertificateDer::from(der.clone()));
                }
                certs
            }
            (CERTIFICATE, _) | (_, Some(_)) => {
                return Err(Failure::violation("invalid certificate field"));
            }
            (_, None) => Vec::new(),
        };
        Ok(Self {
            chain,

            method,
            account: account.clone(),
            key,
            signature,
        })
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_spki(&self.key)
    }

    pub fn signature_valid(&self, exporter: &[u8; 32]) -> bool {
        let Some((algorithm, _)) = user_algorithm(&self.public_key()) else {
            return false;
        };
        if !matches!(
            (self.method, self.chain.is_empty()),
            (AUTH_PUBLICKEY_ML_DSA, true) | (CERTIFICATE, false)
        ) {
            return false;
        }
        let data = signed_data_with_leaf(
            exporter,
            self.method,
            &self.account,
            &self.key,
            self.chain.first().map(|c| c.as_ref()),
        );
        UnparsedPublicKey::new(algorithm, &self.key[22..])
            .verify(&data, &self.signature)
            .is_ok()
    }
}

pub fn result_message(success: bool) -> Message {
    Message::new(AUTH_RESULT, vec![(0, Value::Bool(success))])
}

/// Success of an AUTH_RESULT.
pub fn result_from_message(message: &Message) -> Result<bool, Failure> {
    if message.kind != AUTH_RESULT {
        return Err(Failure::violation(format!(
            "message type {} instead of AUTH_RESULT",
            message.kind
        )));
    }
    match message.field(0) {
        Some(Value::Bool(success)) => Ok(*success),
        _ => Err(Failure::violation(
            "AUTH_RESULT: success missing or not a bool",
        )),
    }
}

/// Deterministic CBOR of `auth-signed-data` (§12.3).
#[cfg(test)]
pub fn signed_data(exporter: &[u8; 32], method: u64, account: &str, key: &[u8]) -> Vec<u8> {
    signed_data_with_leaf(exporter, method, account, key, None)
}

fn signed_data_with_leaf(
    exporter: &[u8; 32],
    method: u64,
    account: &str,
    key: &[u8],
    leaf: Option<&[u8]>,
) -> Vec<u8> {
    let mut fields = vec![
        Value::Text(CONTEXT.to_owned()),
        Value::Bytes(exporter.to_vec()),
        Value::Uint(method),
        Value::Text(account.to_owned()),
        Value::Bytes(key.to_vec()),
    ];
    if let Some(leaf) = leaf {
        fields.push(Value::Bytes(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, leaf)
                .as_ref()
                .to_vec(),
        ));
    }
    cbor::encode(&Value::Array(fields))
}

/// The TLS exporter value of the Connection for user authentication (§12.3).
pub fn exporter(connection: &quinn::Connection) -> Result<[u8; 32], Failure> {
    let mut value = [0u8; 32];
    connection
        .export_keying_material(&mut value, EXPORTER_LABEL, b"")
        .map_err(|e| Failure::new(Code::InternalError, format!("TLS exporter: {e:?}")))?;
    Ok(value)
}

pub struct UserKey {
    pair: PqdsaKeyPair,
}

impl UserKey {
    pub fn create(path: &Path, algorithm: &str) -> Result<Self, KeyFileError> {
        let alg = match algorithm {
            "ml-dsa-44" => &signature::ML_DSA_44_SIGNING,
            "ml-dsa-65" => &signature::ML_DSA_65_SIGNING,
            "ml-dsa-87" => &signature::ML_DSA_87_SIGNING,
            _ => {
                return Err(KeyFileError::Format {
                    path: path.into(),
                    reason: "unsupported ML-DSA algorithm".into(),
                });
            }
        };
        let failure = |_| KeyFileError::Format {
            path: path.into(),
            reason: "ML-DSA key generation failed".into(),
        };
        let pair = PqdsaKeyPair::generate(alg).map_err(failure)?;
        let der = pair.to_pkcs8v1().map_err(failure)?;
        identity::write_private(path, identity::to_pem(der.as_ref()).as_bytes())?;
        Ok(Self { pair })
    }

    pub fn export_pkcs8v1(input: &Path, output: &Path) -> Result<(), KeyFileError> {
        let der = Self::load(input)?
            .pair
            .to_pkcs8v1()
            .map_err(|_| KeyFileError::Format {
                path: input.into(),
                reason: "could not encode ML-DSA key".into(),
            })?;
        identity::write_private(output, identity::to_pem(der.as_ref()).as_bytes())
    }

    pub fn load(path: &Path) -> Result<Self, KeyFileError> {
        let der = identity::read_private_key(path)?;
        [
            &signature::ML_DSA_65_SIGNING,
            &signature::ML_DSA_87_SIGNING,
            &signature::ML_DSA_44_SIGNING,
        ]
        .into_iter()
        .find_map(|alg| PqdsaKeyPair::from_pkcs8(alg, der.secret_pkcs8_der()).ok())
        .map(|pair| Self { pair })
        .ok_or_else(|| KeyFileError::Format {
            path: path.into(),
            reason: "expected an ML-DSA user key".into(),
        })
    }

    #[cfg(test)]
    pub fn generate() -> Self {
        Self {
            pair: PqdsaKeyPair::generate(&signature::ML_DSA_65_SIGNING).unwrap(),
        }
    }

    pub fn public_key(&self) -> PublicKey {
        use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
        let der: PublicKeyX509Der<'_> = self.pair.public_key().as_der().expect("ML-DSA public key");
        PublicKey::from_spki(der.as_ref())
    }

    /// AUTH_REQUEST for `account`, bound to the Connection by `exporter`.
    pub fn request(&self, exporter: &[u8; 32], account: &str) -> AuthRequest {
        self.signed_request(exporter, account, Vec::new())
    }

    pub fn signed_request(
        &self,
        exporter: &[u8; 32],
        account: &str,
        chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> AuthRequest {
        let key = self.public_key().as_spki().to_vec();
        let method = if chain.is_empty() {
            AUTH_PUBLICKEY_ML_DSA
        } else {
            CERTIFICATE
        };
        let data = signed_data_with_leaf(
            exporter,
            method,
            account,
            &key,
            chain.first().map(|c| c.as_ref()),
        );
        let mut signature = vec![0; self.pair.algorithm().signature_len()];
        self.pair
            .sign(&data, &mut signature)
            .expect("ML-DSA signing");
        AuthRequest {
            chain,

            method,
            account: account.to_owned(),
            key,
            signature,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_proof_binds_leaf_exporter_and_account() {
        let signer = UserKey::generate();
        let mut request = signer.signed_request(&[7; 32], "alice", vec![vec![1, 2, 3].into()]);
        let decoded = AuthRequest::from_message(&request.to_message()).unwrap();
        assert_eq!(decoded, request);
        assert!(decoded.signature_valid(&[7; 32]));
        assert!(!decoded.signature_valid(&[8; 32]));
        request.account.push('x');
        assert!(!request.signature_valid(&[7; 32]));
        request.account.pop();
        request.chain[0] = vec![3, 2, 1].into();
        assert!(!request.signature_valid(&[7; 32]));
        request.chain.clear();
        assert!(AuthRequest::from_message(&request.to_message()).is_err());
    }

    #[test]
    fn signature_binds_every_field() {
        let user = UserKey::generate();
        let exporter = [7u8; 32];
        let request = user.request(&exporter, "alice");
        assert!(request.signature_valid(&exporter));
        // Another Connection, Account, method, key or signature: invalid.
        assert!(!request.signature_valid(&[8u8; 32]));
        let changed = |f: fn(&mut AuthRequest)| {
            let mut r = request.clone();
            f(&mut r);
            r.signature_valid(&exporter)
        };
        assert!(!changed(|r| r.account = "bob".into()));
        assert!(!changed(|r| r.method = 2));
        assert!(!changed(
            |r| r.key = UserKey::generate().public_key().as_spki().to_vec()
        ));
        assert!(!changed(|r| r.signature[0] ^= 1));
    }

    #[test]
    fn signed_data_layout() {
        let data = signed_data(&[0u8; 32], 1, "a", &[1u8; 32]);
        let Value::Array(items) = cbor::decode(&data).unwrap() else {
            panic!()
        };
        assert_eq!(items[0], Value::Text("STPT user authentication".into()));
        assert_eq!(items[1], Value::Bytes(vec![0; 32]));
        assert_eq!(items[2], Value::Uint(1));
        assert_eq!(items[3], Value::Text("a".into()));
        assert_eq!(items[4], Value::Bytes(vec![1; 32]));
    }

    #[test]
    fn request_message() {
        let request = UserKey::generate().request(&[0u8; 32], "alice");
        let message = Message::decode(&request.to_message().encode()).unwrap();
        assert_eq!(AuthRequest::from_message(&message).unwrap(), request);

        let mut fields = vec![
            (0, Value::Uint(AUTH_PUBLICKEY_ML_DSA)),
            (1, Value::Text("alice".into())),
            (2, Value::Bytes(request.key)),
            (3, Value::Bytes(request.signature)),
        ];
        let parse = |fields: &Vec<(u64, Value)>| {
            AuthRequest::from_message(&Message::new(AUTH_REQUEST, fields.clone()))
        };
        assert!(parse(&fields).is_ok());
        for (i, bad) in [
            (0, Value::Nint(0)),
            (1, Value::Bytes(b"alice".to_vec())),
            (2, Value::Bytes(vec![0; 31])),
            (3, Value::Bytes(vec![0; 65])),
            (3, Value::Text("x".into())),
        ] {
            let mut f = fields.clone();
            f[i].1 = bad;
            assert_eq!(
                parse(&f).unwrap_err().code,
                Code::ProtocolViolation,
                "{f:?}"
            );
        }
        fields[1].1 = Value::Text("a".repeat(MAX_ACCOUNT_LEN + 1));
        assert_eq!(parse(&fields).unwrap_err().code, Code::LimitExceeded);
        fields[1].1 = Value::Text("a".repeat(MAX_ACCOUNT_LEN));
        assert!(parse(&fields).is_ok());
    }

    #[test]
    fn result_messages() {
        for success in [true, false] {
            let message = Message::decode(&result_message(success).encode()).unwrap();
            assert_eq!(result_from_message(&message), Ok(success));
        }
        let bad = Message::new(AUTH_RESULT, vec![(0, Value::Uint(1))]);
        assert!(result_from_message(&bad).is_err());
        assert!(result_from_message(&Message::new(AUTH_REQUEST, vec![])).is_err());
    }

    #[test]
    fn all_parameter_sets_and_retired_methods() {
        for alg in [
            &signature::ML_DSA_44_SIGNING,
            &signature::ML_DSA_65_SIGNING,
            &signature::ML_DSA_87_SIGNING,
        ] {
            let user = UserKey {
                pair: PqdsaKeyPair::generate(alg).unwrap(),
            };
            let mut r = user.request(&[1; 32], "alice");
            assert!(
                AuthRequest::from_message(&r.to_message())
                    .unwrap()
                    .signature_valid(&[1; 32])
            );
            for method in 1..=3 {
                r.method = method;
                assert!(!r.signature_valid(&[1; 32]));
                assert!(AuthRequest::from_message(&r.to_message()).is_err());
            }
        }
    }
}
