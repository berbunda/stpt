//! Authorization of user keys on the Server (PROTOCOL.md §12.4).
//!
//! The keys of the Account NAME are in the file NAME of the authorized keys directory
//! (default `/etc/stpt/authorized_keys`), kept by the administrator. One key per line:
//! the base64 of its SubjectPublicKeyInfo, as the second line of
//! `openssl pkey -in KEY -pubout` shows it, optionally followed by a label of 1–64
//! bytes. Empty lines and lines starting with `#` are ignored. Directory and file
//! must be owned by root (or by the user the Server runs as) and must not be writable
//! by group or others.

use rustls::pki_types::{CertificateDer, UnixTime};
use std::fmt;
use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::auth::{AuthRequest, ed25519_raw, ed25519_spki};
use crate::identity::{Fingerprint, PublicKey};

/// Maximum length of a key label in bytes (§15.10).
const MAX_LABEL_LEN: usize = 64;

pub fn validate_label(label: &str) -> Result<String, &'static str> {
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return Err("label must be 1 to 64 bytes");
    }
    if label.chars().any(char::is_control) || label.trim() != label {
        return Err("label contains a control character or surrounding whitespace");
    }
    Ok(label.to_owned())
}

#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum Right {
    Create,
    Attach,
    List,
    Manage,
    History,
    Files,
    ClientFiles,
    Forward,
}

const RIGHTS: &[(&str, Right)] = &[
    ("create", Right::Create),
    ("attach", Right::Attach),
    ("list", Right::List),
    ("manage", Right::Manage),
    ("history", Right::History),
    ("files", Right::Files),
    ("client-files", Right::ClientFiles),
    ("forward", Right::Forward),
];

impl Right {
    pub(crate) fn from_tag(tag: u8) -> Option<Self> {
        RIGHTS
            .iter()
            .map(|(_, right)| *right)
            .find(|right| *right as u8 == tag)
    }
}

impl std::str::FromStr for Right {
    type Err = &'static str;
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        RIGHTS
            .iter()
            .find(|(label, _)| *label == name)
            .map(|(_, right)| *right)
            .ok_or("unknown or empty key right")
    }
}

/// Legacy entries are unrestricted, including for future rights. An explicit
/// allowlist grants only the named operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rights {
    Unrestricted,
    Allow(u16),
}

impl Rights {
    pub fn permits(self, right: Right) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Allow(bits) => bits & (1 << right as u8) != 0,
        }
    }

    fn parse(names: &str) -> Result<Self, &'static str> {
        let mut bits = 0;
        if names != "none" {
            for name in names.split(',') {
                let right: Right = name.parse()?;
                let bit = 1 << right as u8;
                if bits & bit != 0 {
                    return Err("duplicate key right");
                }
                bits |= bit;
            }
        }
        Ok(Self::Allow(bits))
    }
}

impl fmt::Display for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<_> = RIGHTS
            .iter()
            .filter(|(_, right)| self.permits(*right))
            .map(|(name, _)| *name)
            .collect();
        if names.is_empty() {
            f.write_str("none")
        } else {
            f.write_str(&names.join(","))
        }
    }
}

/// Operating system Accounts.
pub trait Accounts: Send + Sync {
    fn exists(&self, name: &str) -> bool;
}

/// Accounts of the system user database (`getpwnam`).
pub struct SystemAccounts {
    #[cfg(windows)]
    transport: Option<String>,
    #[cfg(windows)]
    session_names: Vec<String>,
    #[cfg(unix)]
    deny_root: bool,
}
impl SystemAccounts {
    #[cfg(windows)]
    pub fn for_transport(mut self, name: String, session_names: Vec<String>) -> Self {
        self.session_names = session_names;
        self.transport = Some(name);
        self
    }
    pub fn new(_deny_root: bool) -> Self {
        Self {
            #[cfg(unix)]
            deny_root: _deny_root,
            #[cfg(windows)]
            transport: None,
            #[cfg(windows)]
            session_names: Vec::new(),
        }
    }
}

impl Accounts for SystemAccounts {
    #[cfg(unix)]
    fn exists(&self, name: &str) -> bool {
        matches!(nix::unistd::User::from_name(name), Ok(Some(user)) if !self.deny_root || !user.uid.is_root())
    }

    /// Windows deliberately serves only its exact current process Account.
    #[cfg(windows)]
    fn exists(&self, name: &str) -> bool {
        self.transport.as_ref().map_or_else(
            || matches!(crate::process::Account::lookup(name), Ok(Some(_))),
            |served| name == served || self.session_names.iter().any(|n| n == name),
        )
    }
}

/// Result of a successful user authentication: the Authentication Context (§1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    pub rights: Rights,
    pub account: String,
    /// The raw Ed25519 public key that authenticated.
    pub key: [u8; 32],
    pub fingerprint: Fingerprint,
    pub label: Option<String>,
}

/// A user key as the Session list shows it (§15.10): the raw key and its label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub key: [u8; 32],
    pub label: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaPolicy {
    bundle: PathBuf,
    grants: Vec<CaGrant>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CaGrant {
    account: String,
    uri: String,
    rights: String,
}

struct Issuer {
    bundle: PathBuf,
    authority: Arc<crate::pki::Authority>,
    grants: std::collections::HashMap<(String, String), Rights>,
}

#[derive(Default)]
pub struct CaRules(Vec<Issuer>);

impl CaRules {
    pub fn load(policies: Vec<CaPolicy>, previous: &Self) -> io::Result<Self> {
        let mut issuers = Vec::new();
        for policy in policies {
            let cached = previous
                .0
                .iter()
                .find(|i| i.bundle == policy.bundle)
                .map(|i| &i.authority);
            let authority = crate::pki::Authority::load_cached(&policy.bundle, cached)?;
            authority.check_crl_dates(rustls::pki_types::UnixTime::now())?;
            let mut grants = std::collections::HashMap::new();
            for grant in policy.grants {
                let rights = Rights::parse(&grant.rights).map_err(io::Error::other)?;
                if !valid_file_name(&grant.account)
                    || grant.uri.is_empty()
                    || !grant.uri.is_ascii()
                    || grants.insert((grant.account, grant.uri), rights).is_some()
                {
                    return Err(io::Error::other("invalid or ambiguous certificate grant"));
                }
            }
            if issuers.iter().any(|other: &Issuer| {
                authority.same_anchor(&other.authority)
                    && grants.keys().any(|grant| other.grants.contains_key(grant))
            }) {
                return Err(io::Error::other(
                    "duplicate certificate grant for the same CA",
                ));
            }
            issuers.push(Issuer {
                bundle: policy.bundle,
                authority,
                grants,
            });
        }
        Ok(Self(issuers))
    }

    fn same(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self.0.iter().zip(&other.0).all(|(a, b)| {
                a.bundle == b.bundle
                    && Arc::ptr_eq(&a.authority, &b.authority)
                    && a.grants == b.grants
            })
    }

    pub fn check(
        &self,
        account: &str,
        chain: &[CertificateDer<'_>],
    ) -> io::Result<(crate::pki::Verified, Rights)> {
        let (leaf, intermediates) = chain
            .split_first()
            .ok_or_else(|| io::Error::other("empty certificate chain"))?;
        let now = UnixTime::now();
        let mut matched = None;
        let mut last_failure = None;
        let mut trusted = false;
        for issuer in &self.0 {
            match issuer.authority.verify(leaf, intermediates, None, now) {
                Ok(verified) => {
                    trusted = true;
                    let uri = verified.uri.as_ref().expect("verified user URI");
                    if let Some(rights) = issuer.grants.get(&(account.to_owned(), uri.clone()))
                        && matched.replace((verified, *rights)).is_some()
                    {
                        return Err(io::Error::other("ambiguous certificate grant"));
                    }
                }
                Err(e) => last_failure = Some(e),
            }
        }
        matched.ok_or_else(|| {
            if trusted {
                io::Error::other("no grant for this Account and certificate URI")
            } else {
                last_failure.unwrap_or_else(|| io::Error::other("no user CA configured"))
            }
        })
    }
}

pub struct Authorizer {
    rules: RwLock<Arc<CaRules>>,
    dir: PathBuf,
    accounts: Box<dyn Accounts>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthorizedKey {
    method: u64,
    rights: Rights,
    key: [u8; 32],
    label: Option<String>,
}

impl Authorizer {
    pub fn new(dir: PathBuf, accounts: Box<dyn Accounts>) -> Self {
        Self {
            dir,
            accounts,
            rules: Default::default(),
        }
    }

    pub fn offers_ca(&self) -> bool {
        !self.rules.read().expect("policy lock").0.is_empty()
    }

    pub fn replace_ca(&self, policies: Vec<CaPolicy>) -> io::Result<bool> {
        let previous = self.rules.read().expect("policy lock").clone();
        let candidate = CaRules::load(policies, &previous)?;
        if candidate.same(&previous) {
            return Ok(false);
        }
        *self.rules.write().expect("policy lock") = Arc::new(candidate);
        Ok(true)
    }

    /// Decides on an AUTH_REQUEST. Every check runs, whichever of them fails, and the
    /// decision is made once after all of them (§12.4). `Err` holds the exact reason
    /// for the Server log; the Client learns nothing of it.
    pub fn decide(&self, request: &AuthRequest, exporter: &[u8; 32]) -> Result<Accepted, String> {
        let signature = request.signature_valid(exporter);
        let account = self.accounts.exists(&request.account);
        if request.method == crate::auth::CERTIFICATE {
            let rules = self.rules.read().expect("policy lock").clone();
            let rights = rules.check(&request.account, &request.chain).ok().and_then(
                |(verified, rights)| {
                    (ed25519_raw(&verified.key) == Some(request.key)).then_some(rights)
                },
            );
            return match (signature, account, rights) {
                (true, true, Some(rights)) => Ok(Accepted {
                    rights,
                    account: request.account.clone(),
                    key: request.key,
                    fingerprint: ed25519_spki(&request.key).fingerprint(),
                    label: None,
                }),
                _ => Err("certificate authentication refused".into()),
            };
        }
        let keys = self.keys(&request.account);
        let entry = keys.as_ref().ok().and_then(|keys| {
            keys.iter()
                .find(|k| k.key == request.key && k.method == request.method)
        });
        match (signature, account, &keys, entry) {
            (true, true, Ok(_), Some(entry)) => Ok(Accepted {
                rights: entry.rights,
                account: request.account.clone(),
                key: request.key,
                fingerprint: ed25519_spki(&request.key).fingerprint(),
                label: entry.label.clone(),
            }),
            (false, ..) => Err("invalid signature".to_owned()),
            (_, false, ..) => Err("no such Account".to_owned()),
            (.., Err(e), _) => Err(e.to_string()),
            _ => Err("key not authorized for the Account".to_owned()),
        }
    }

    /// Authorized keys of `account`.
    fn keys(&self, account: &str) -> Result<Vec<AuthorizedKey>, KeysError> {
        if !valid_file_name(account) {
            return Err(KeysError::InvalidName);
        }
        let dir_meta = fs::metadata(&self.dir).map_err(|e| KeysError::io(&self.dir, e))?;
        check_owner_and_mode(&dir_meta, &self.dir)?;
        let path = self.dir.join(account);
        #[cfg(unix)]
        let mut file = File::open(&path).map_err(|e| KeysError::io(&path, e))?;
        #[cfg(windows)]
        let mut file =
            crate::windows_security::open_read(&path).map_err(|e| KeysError::io(&path, e))?;
        let meta = file.metadata().map_err(|e| KeysError::io(&path, e))?;
        if !meta.is_file() {
            return Err(KeysError::Unsafe {
                path,
                what: "not a regular file",
            });
        }
        #[cfg(unix)]
        check_owner_and_mode(&meta, &path)?;
        #[cfg(windows)]
        crate::windows_security::check_handle(&file, false).map_err(|e| KeysError::io(&path, e))?;
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|e| KeysError::io(&path, e))?;
        parse(&text).map_err(|(line, reason)| KeysError::Syntax { path, line, reason })
    }
}

#[derive(Debug)]
enum KeysError {
    InvalidName,
    Io {
        path: PathBuf,
        source: io::Error,
    },
    Unsafe {
        path: PathBuf,
        what: &'static str,
    },
    Syntax {
        path: PathBuf,
        line: usize,
        reason: &'static str,
    },
}

impl KeysError {
    fn io(path: &Path, source: io::Error) -> Self {
        Self::Io {
            path: path.to_owned(),
            source,
        }
    }
}

impl fmt::Display for KeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => f.write_str("Account name not usable as a file name"),
            Self::Io { path, source } if source.kind() == io::ErrorKind::NotFound => {
                write!(f, "no authorized keys file {}", path.display())
            }
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Unsafe { path, what } => {
                write!(f, "{}: {what}, ignored", path.display())
            }
            Self::Syntax { path, line, reason } => {
                write!(f, "{}:{line}: {reason}, file ignored", path.display())
            }
        }
    }
}

/// An Account name that names a file inside the directory and nothing else.
fn valid_file_name(name: &str) -> bool {
    (!cfg!(windows) || crate::file_protocol::valid_windows_component(name))
        && !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

/// Only the administrator may change authorized keys: owner root or the Server's
/// own user, not writable by group or others.
#[cfg(unix)]
fn check_owner_and_mode(meta: &fs::Metadata, path: &Path) -> Result<(), KeysError> {
    use std::os::unix::fs::MetadataExt;
    let unsafe_because = |what| {
        Err(KeysError::Unsafe {
            path: path.to_owned(),
            what,
        })
    };
    let owner = meta.uid();
    if !crate::pki::trusted_policy_uid(owner) {
        return unsafe_because("not owned by root");
    }
    if meta.mode() & 0o022 != 0 {
        return unsafe_because("writable by group or others");
    }
    Ok(())
}

#[cfg(windows)]
fn check_owner_and_mode(_meta: &fs::Metadata, path: &Path) -> Result<(), KeysError> {
    crate::windows_security::check(path).map_err(|e| KeysError::io(path, e))
}

/// Parses an authorized keys file; an invalid line invalidates the whole file.
fn parse(text: &str) -> Result<Vec<AuthorizedKey>, (usize, &'static str)> {
    let mut keys = Vec::new();
    let mut seen = std::collections::HashMap::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let error = |reason| (n + 1, reason);
        let (rights, line) = match line.strip_prefix("allow=") {
            Some(rest) => {
                let (names, key_line) = rest
                    .split_once(char::is_whitespace)
                    .ok_or_else(|| error("missing key after allowlist"))?;
                (Rights::parse(names).map_err(error)?, key_line.trim_start())
            }
            None => (Rights::Unrestricted, line),
        };
        let (encoded, label) = match line.split_once(char::is_whitespace) {
            Some((key, label)) => (key, label.trim()),
            None => (line, ""),
        };
        let (method, encoded) = match encoded.strip_prefix("fido2:") {
            Some(encoded) => (crate::auth::FIDO2, encoded),
            None => (crate::hello::AUTH_PUBLICKEY_ED25519, encoded),
        };
        let key = PublicKey::from_base64(encoded)
            .as_ref()
            .and_then(ed25519_raw)
            .ok_or_else(|| error("not the base64 of an Ed25519 public key"))?;
        let label = match label {
            "" => None,
            l => Some(validate_label(l).map_err(error)?),
        };
        if let Some(previous) = seen.insert(key, (method, rights))
            && (previous != (method, Rights::Unrestricted) || rights != Rights::Unrestricted)
        {
            return Err(error("duplicate restricted key"));
        }
        keys.push(AuthorizedKey {
            method,
            key,
            label,
            rights,
        });
    }
    Ok(keys)
}

/// Authorized keys files for tests of other modules.
#[cfg(test)]
pub mod test_support {
    use std::fs;
    use std::path::Path;

    /// Creates `dir` and writes its keys file `name` with the modes an administrator
    /// gives them (0755, 0644), whatever the umask.
    pub fn keys_file(dir: &Path, name: &str, text: &str) {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::keys_file;
    use super::*;
    use crate::auth::UserKey;

    struct These(&'static [&'static str]);

    impl Accounts for These {
        fn exists(&self, name: &str) -> bool {
            self.0.contains(&name)
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("stpt-authorized-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn line(key: &UserKey, label: &str) -> String {
        format!("{} {label}\n", key.public_key().to_base64())
    }

    #[test]
    fn parse_entries() {
        let a = UserKey::generate();
        let b = UserKey::generate();
        let text = format!("# keys\n\n{}{}", line(&a, "laptop work"), line(&b, ""));
        let keys = parse(&text).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].key, a.raw_public());
        assert_eq!(keys[0].label.as_deref(), Some("laptop work"));
        assert_eq!(keys[1].label, None);

        let server_key = crate::identity::ServerKey::generate().public_key();
        assert!(parse(&format!("{} srv", server_key.to_base64())).is_ok());
        for (text, n) in [
            ("AAAA".to_owned(), 1),
            ("# c\nnot-base64!".to_owned(), 2),
            (format!("{}x{}", line(&a, ""), "y".repeat(65)), 2),
            (line(&a, &"y".repeat(65)), 1),
            (line(&a, "a\u{7}b"), 1),
        ] {
            assert_eq!(parse(&text).unwrap_err().0, n, "{text}");
        }
        assert!(parse(&line(&a, &"y".repeat(64))).is_ok());
    }

    #[test]
    fn restricted_key_syntax() {
        let k = UserKey::generate().public_key().to_base64();
        let entry = |names: &str| format!("allow={names} {k} laptop");
        for invalid in [
            "",
            "new",
            "list,list",
            "List",
            "none,list",
            "list,",
            ",list",
        ] {
            assert!(parse(&entry(invalid)).is_err());
        }
        let restricted = entry("files,list");
        for text in [
            format!("{restricted}\n{k}"),
            format!("{k}\n{restricted}"),
            format!("{restricted}\n{restricted}"),
        ] {
            assert!(parse(&text).is_err());
        }
        assert!(
            parse(&format!("{k} allow=none")).unwrap()[0]
                .rights
                .permits(Right::Forward)
        );
        let rights = parse(&restricted).unwrap()[0].rights;
        assert!(rights.permits(Right::Files) && rights.permits(Right::List));
        assert!(!rights.permits(Right::Forward));
        assert_eq!(parse(&entry("none")).unwrap()[0].rights, Rights::Allow(0));
    }

    #[test]
    fn file_names() {
        for good in ["alice", "a.b", "..x", "user@domain", "-x"] {
            assert!(valid_file_name(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            "../etc/shadow",
            "a/b",
            "a\\b",
            "a\nb",
            "a\0b",
        ] {
            assert!(!valid_file_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn decisions() {
        let dir = temp_dir("decide");
        let user = UserKey::generate();
        let other = UserKey::generate();
        let entries = line(&user, "laptop") + &line(&user, "later label");
        keys_file(&dir, "alice", &entries);
        keys_file(&dir, "ghost", &line(&user, ""));
        let authorizer = Authorizer::new(dir.clone(), Box::new(These(&["alice", "bob"])));
        let exporter = [3u8; 32];
        let decide = |key: &UserKey, account: &str| {
            authorizer.decide(&key.request(&exporter, account), &exporter)
        };

        let accepted = decide(&user, "alice").unwrap();
        assert_eq!(accepted.account, "alice");
        assert_eq!(accepted.label.as_deref(), Some("laptop"));
        assert_eq!(accepted.fingerprint, user.public_key().fingerprint());

        assert_eq!(
            decide(&other, "alice").unwrap_err(),
            "key not authorized for the Account"
        );
        assert_eq!(decide(&user, "ghost").unwrap_err(), "no such Account");
        assert!(
            decide(&user, "bob")
                .unwrap_err()
                .starts_with("no authorized keys file")
        );
        assert_eq!(decide(&user, "../alice").unwrap_err(), "no such Account");
        let mut forged = user.request(&exporter, "alice");
        forged.signature[0] ^= 1;
        assert_eq!(
            authorizer.decide(&forged, &exporter).unwrap_err(),
            "invalid signature"
        );
        // Signed for another Connection.
        let relayed = user.request(&[4u8; 32], "alice");
        assert_eq!(
            authorizer.decide(&relayed, &exporter).unwrap_err(),
            "invalid signature"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn writable_files_are_ignored() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("modes");
        let user = UserKey::generate();
        let path = dir.join("alice");
        fs::write(&path, line(&user, "")).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let authorizer = Authorizer::new(dir.clone(), Box::new(These(&["alice"])));
        let exporter = [0u8; 32];
        let decide = || authorizer.decide(&user.request(&exporter, "alice"), &exporter);
        assert!(decide().is_ok());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(
            decide()
                .unwrap_err()
                .contains("writable by group or others")
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            decide()
                .unwrap_err()
                .contains("writable by group or others")
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
