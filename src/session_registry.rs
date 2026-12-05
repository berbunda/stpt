//! Session policy state held by the authorization process. Transport handles are
//! indexed by the opaque IDs returned by this registry.
use crate::authorized::Right;
use crate::{
    cbor::{self, Value},
    session::Policy,
    terminal::SessionId,
    wire::{Code, Failure},
};
use Value::{Array, Bool, Bytes, Null, Text, Uint};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub(crate) const RESERVE: u64 = 1;
pub(crate) const COMMIT: u64 = 2;
pub(crate) const REMOVE: u64 = 3;
pub(crate) const OWNED: u64 = 4;
pub(crate) const LIST: u64 = 5;
pub(crate) const ATTACH: u64 = 6;
pub(crate) const DETACH: u64 = 7;
pub(crate) const CLEAR: u64 = 8;
pub(crate) const ACTIVATE: u64 = 9;
pub(crate) const ROUTES: u64 = 10;
pub(crate) const ACTIVE: u64 = 11;
pub(crate) const EXIT: u64 = 12;
pub(crate) const REMAINING: u64 = 13;
pub(crate) const EXPIRE: u64 = 14;
pub(crate) const WRITABLE: u64 = 15;

pub(crate) const SELECT: u64 = 16;
pub(crate) const END: u64 = 17;

struct Entry {
    owner: String,
    name: Option<String>,
    committed: bool,
    broker_started: bool,
    ending: bool,
    detach: Option<Duration>,
    idle: Option<Instant>,
    exited: Option<Instant>,
    creator: Option<Vec<u8>>,
    sid: Vec<u8>,
    slots: BTreeMap<u64, (bool, Vec<u8>)>,
    active: Option<u64>,
}
impl Entry {
    fn remaining(&self, now: Instant, retention: Duration) -> Option<Duration> {
        if self.ending || !self.slots.is_empty() {
            return None;
        }
        let idle = self.idle?;
        let detach = self
            .detach
            .map(|d| d.saturating_sub(now.duration_since(idle)));
        let exited = self
            .exited
            .map(|t| retention.saturating_sub(now.duration_since(t)));
        detach.into_iter().chain(exited).min()
    }
}
pub(crate) struct Registry {
    entries: BTreeMap<SessionId, Entry>,
    policy: Policy,
}
pub(crate) fn id_value(id: SessionId) -> Value {
    Bytes(id.0.to_vec())
}
pub(crate) fn session_id(v: &Value) -> Option<SessionId> {
    if let Bytes(b) = v {
        Some(SessionId(b.as_slice().try_into().ok()?))
    } else {
        None
    }
}
impl Registry {
    pub(crate) fn new(policy: Policy) -> Self {
        Self {
            entries: BTreeMap::new(),
            policy,
        }
    }
    pub(crate) fn approve_broker(&mut self, manifest: &[u8]) -> bool {
        let Ok(Array(fields)) = cbor::decode(manifest) else {
            return false;
        };
        let [
            Text(role),
            id,
            Text(owner),
            Text(scope),
            Bytes(nonce),
            Bytes(digest),
        ] = fields.as_slice()
        else {
            return false;
        };
        if role != crate::session::broker::ROLE || nonce.len() != 16 || digest.len() != 32 {
            return false;
        }
        let Some(entry) = session_id(id).and_then(|id| self.entries.get_mut(&id)) else {
            return false;
        };
        if entry.committed || entry.broker_started || entry.owner != *owner {
            return false;
        }
        #[cfg(windows)]
        if entry.sid != scope.as_bytes() {
            return false;
        }
        #[cfg(unix)]
        if !nix::unistd::User::from_name(owner)
            .ok()
            .flatten()
            .is_some_and(|u| u.uid.to_string() == *scope)
        {
            return false;
        }
        entry.broker_started = true;
        true
    }
    pub(crate) fn expire(&mut self, now: Instant) {
        for entry in self.entries.values_mut() {
            if entry.remaining(now, self.policy.exited_retention) == Some(Duration::ZERO) {
                entry.ending = true;
            }
        }
    }
    pub(crate) fn exchange(
        &mut self,
        data: &[u8],
        verify: impl Fn(&[u8], &str, Right) -> bool,
    ) -> Vec<u8> {
        let result = match cbor::decode(data) {
            Ok(Array(args)) => self.apply(&args, Instant::now(), verify),
            _ => Err(Code::InternalError),
        };
        cbor::encode(&match result {
            Ok(v) => Array(vec![Uint(0), v]),
            Err(c) => Array(vec![Uint(c as u64)]),
        })
    }
    fn apply(
        &mut self,
        args: &[Value],
        now: Instant,
        verify: impl Fn(&[u8], &str, Right) -> bool,
    ) -> Result<Value, Code> {
        let bad = Code::InternalError;
        let [Uint(op), rest @ ..] = args else {
            return Err(bad);
        };
        if let (LIST, [Text(owner)]) = (*op, rest) {
            return Ok(Array(
                self.entries
                    .iter()
                    .filter(|(_, e)| e.committed && e.owner == *owner)
                    .map(|(id, _)| id_value(*id))
                    .collect(),
            ));
        }
        let (id, fields) = rest.split_first().ok_or(bad)?;
        let id = session_id(id).ok_or(bad)?;
        if let (RESERVE, [Text(owner), name, timeout, Bytes(proof)]) = (*op, fields) {
            if !verify(proof, owner, Right::Create) {
                return Err(Code::ChannelRejected);
            }
            let name = match name {
                Null => None,
                Text(s) => Some(s.clone()),
                _ => return Err(bad),
            };
            let detach = match timeout {
                Null => None,
                Uint(t) => Some(Duration::from_secs(
                    (*t).min(super::session::MAX_DETACH_TIMEOUT),
                )),
                _ => return Err(bad),
            };
            if self.entries.contains_key(&id) {
                return Err(bad);
            }
            let owned = self.entries.values().filter(|e| e.owner == *owner);
            if owned.clone().count() >= self.policy.sessions_per_account {
                return Err(Code::LimitExceeded);
            }
            if name.is_some() && owned.into_iter().any(|e| e.name == name) {
                return Err(Code::SessionNameInUse);
            }
            self.entries.insert(
                id,
                Entry {
                    owner: owner.clone(),
                    creator: Some(proof.clone()),
                    sid: proof.get(66..).unwrap_or_default().to_vec(),
                    name,
                    detach,
                    idle: None,
                    exited: None,
                    committed: false,
                    broker_started: false,
                    ending: false,
                    slots: BTreeMap::new(),
                    active: None,
                },
            );
            return Ok(Null);
        }
        if *op == REMOVE {
            self.entries.remove(&id);
            return Ok(Null);
        }
        let e = self.entries.get_mut(&id).ok_or(Code::SessionNotFound)?;
        if *op == COMMIT && !e.committed {
            e.committed = true;
            e.idle = Some(now);
            return Ok(Null);
        }
        if !e.committed {
            return Err(Code::SessionNotFound);
        }
        match (*op, fields) {
            (END, []) => {
                e.ending = true;
                Ok(Null)
            }
            (SELECT, [target, Array(live)]) => {
                if e.ending || e.exited.is_some() {
                    return Err(Code::SessionNotFound);
                }
                let target = match target {
                    Null => None,
                    Uint(id) => Some(*id),
                    _ => return Err(bad),
                };
                let routes = e
                    .slots
                    .keys()
                    .filter(|id| live.contains(&Uint(**id)))
                    .map(|id| (*id, ()));
                Ok(match crate::session_local::select(routes, target) {
                    Ok((id, ())) => Uint(id),
                    Err(reason) => Text(reason.into()),
                })
            }
            (OWNED, [Text(owner)]) => Ok(Bool(*owner == e.owner)),
            (
                ATTACH,
                [
                    Text(owner),
                    Uint(slot),
                    Bool(ro),
                    Bool(take),
                    Bytes(proof),
                    Bool(first),
                ],
            ) => {
                if e.ending || *owner != e.owner {
                    return Err(Code::SessionNotFound);
                }
                let right = if *first { Right::Create } else { Right::Attach };
                if !verify(proof, owner, right) || (*first && e.creator.as_ref() != Some(proof)) {
                    return Err(Code::ChannelRejected);
                }
                if proof.get(66..).unwrap_or_default() != e.sid {
                    return Err(Code::SessionNotFound);
                }
                let binding = proof.get(..32).ok_or(bad)?;
                if e.slots.values().any(|(_, b)| b == binding) {
                    return Err(Code::ChannelRejected);
                }
                if e.slots.contains_key(slot) {
                    return Err(bad);
                }
                if *take {
                    e.slots.clear();
                    e.active = None
                }
                if e.slots.len() >= self.policy.attachments_per_session {
                    return Err(Code::LimitExceeded);
                }
                e.slots.insert(*slot, (*ro, binding.to_vec()));
                if *first {
                    e.creator = None;
                }
                e.idle = None;
                if !ro {
                    e.active = Some(*slot)
                }
                Ok(Null)
            }
            (DETACH, [Uint(id)]) => {
                e.slots.remove(id);
                if e.active == Some(*id) {
                    e.active = None
                }
                if e.slots.is_empty() {
                    e.idle.get_or_insert(now);
                }
                Ok(Null)
            }
            (CLEAR, []) => {
                e.slots.clear();
                e.active = None;
                e.idle.get_or_insert(now);
                Ok(Null)
            }
            (ACTIVATE | WRITABLE, [Uint(id)]) => {
                if e.ending || !matches!(e.slots.get(id), Some((false, _))) {
                    return Err(Code::ChannelRejected);
                }
                if *op == ACTIVATE {
                    e.active = Some(*id)
                }
                Ok(Null)
            }
            (ROUTES, []) => Ok(Array(e.slots.keys().copied().map(Uint).collect())),
            (ACTIVE, []) => Ok(e.active.map_or(Null, Uint)),
            (EXIT, []) => {
                e.exited.get_or_insert(now);
                Ok(Null)
            }
            (REMAINING, []) => Ok(e
                .remaining(now, self.policy.exited_retention)
                .map_or(Null, |d| Uint(d.as_millis() as u64))),
            (EXPIRE, []) => {
                let due = e.remaining(now, self.policy.exited_retention) == Some(Duration::ZERO);
                e.ending |= due;
                Ok(Bool(e.ending))
            }
            _ => Err(bad),
        }
    }
}

#[derive(Clone)]
pub(crate) enum Client {
    Remote(crate::authorization_service::Service),
    #[cfg(test)]
    Local(std::sync::Arc<std::sync::Mutex<Registry>>),
}
impl Client {
    pub(crate) fn call(
        &self,
        op: u64,
        id: Option<SessionId>,
        fields: Vec<Value>,
    ) -> Result<Value, Failure> {
        let mut args = vec![Uint(op)];
        args.extend(id.map(id_value));
        args.extend(fields);
        let data = cbor::encode(&Array(args));
        let reply = match self {
            Self::Remote(s) => s.registry(data)?,
            #[cfg(test)]
            Self::Local(r) => r.lock().unwrap().exchange(&data, |_, _, _| true),
        };
        let invalid = || Failure::new(Code::InternalError, "invalid registry response");
        let Array(v) = cbor::decode(&reply).map_err(|_| invalid())? else {
            return Err(invalid());
        };
        match v.as_slice() {
            [Uint(0), v] => Ok(v.clone()),
            [Uint(code)] => Err(Failure::new(
                Code::from_value(*code).ok_or_else(invalid)?,
                "Session registry refused operation",
            )),
            _ => Err(invalid()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_approval_consumes_only_the_reserved_native_account() {
        let mut registry = Registry::new(Policy::DEFAULT);
        let id = SessionId::generate();
        #[cfg(unix)]
        let (owner, scope) = {
            let user = nix::unistd::User::from_uid(nix::unistd::geteuid())
                .unwrap()
                .unwrap();
            (user.name, user.uid.to_string())
        };
        #[cfg(windows)]
        let (owner, scope) = (
            crate::process::Account::current_name().unwrap(),
            crate::windows_security::current_sid_text().unwrap(),
        );
        let mut proof = vec![0; 66];
        proof.extend(scope.bytes());
        registry
            .apply(
                &[
                    Uint(RESERVE),
                    id_value(id),
                    Text(owner.clone()),
                    Null,
                    Null,
                    Bytes(proof),
                ],
                Instant::now(),
                |_, _, _| true,
            )
            .unwrap();
        let launch = |subject: &str, identity: &str| {
            cbor::encode(&Array(vec![
                Text(crate::session::broker::ROLE.into()),
                id_value(id),
                Text(subject.into()),
                Text(identity.into()),
                Bytes(vec![0; 16]),
                Bytes(vec![0; 32]),
            ]))
        };
        assert!(!registry.approve_broker(&launch("other", &scope)));
        assert!(!registry.approve_broker(&launch(&owner, "wrong identity")));
        let request = launch(&owner, &scope);
        assert!(registry.approve_broker(&request));
        assert!(!registry.approve_broker(&request));
    }

    #[test]
    fn retained_session_expires_only_after_its_last_route_is_gone() {
        let mut registry = Registry::new(Policy::DEFAULT);
        let id = id_value(SessionId([1; 16]));
        let owner = Text("alice".into());
        let start = Instant::now();
        let proof = Bytes(vec![1; 66]);
        let request = |op, fields: Vec<Value>| {
            let mut args = vec![Uint(op), id.clone()];
            args.extend(fields);
            args
        };
        let reserve = request(RESERVE, vec![owner.clone(), Null, Uint(2), proof.clone()]);
        assert_eq!(
            registry.apply(&reserve, start, |_, _, _| false),
            Err(Code::ChannelRejected)
        );
        let allow = |_: &[u8], _: &str, _: Right| true;
        registry.apply(&reserve, start, allow).unwrap();
        registry
            .apply(&request(COMMIT, vec![]), start, allow)
            .unwrap();
        let attach = |slot, who: Value, proof: Value, take, first| {
            request(
                ATTACH,
                vec![who, Uint(slot), Bool(false), Bool(take), proof, Bool(first)],
            )
        };
        registry
            .apply(
                &attach(1, owner.clone(), proof.clone(), false, true),
                start,
                allow,
            )
            .unwrap();
        assert_eq!(
            registry.apply(
                &attach(2, owner.clone(), proof.clone(), false, false),
                start,
                allow
            ),
            Err(Code::ChannelRejected)
        );
        let later = start + Duration::from_secs(10);
        registry.expire(later);
        assert_eq!(
            registry.apply(&request(ACTIVE, vec![]), later, allow),
            Ok(Uint(1))
        );
        assert_eq!(
            registry.apply(
                &attach(2, Text("bob".into()), Bytes(vec![2; 66]), true, false),
                later,
                allow
            ),
            Err(Code::SessionNotFound)
        );
        registry
            .apply(
                &attach(2, owner.clone(), Bytes(vec![2; 66]), true, false),
                later,
                allow,
            )
            .unwrap();
        assert_eq!(
            registry.apply(&request(WRITABLE, vec![Uint(1)]), later, allow),
            Err(Code::ChannelRejected)
        );
        assert_eq!(
            registry.apply(&request(ROUTES, vec![]), later, allow),
            Ok(Array(vec![Uint(2)]))
        );
        registry
            .apply(&request(DETACH, vec![Uint(2)]), later, allow)
            .unwrap();
        let reconnect = later + Duration::from_secs(1);
        registry
            .apply(
                &attach(3, owner.clone(), proof.clone(), false, false),
                reconnect,
                allow,
            )
            .unwrap();
        registry.expire(reconnect + Duration::from_secs(2));
        registry
            .apply(
                &request(DETACH, vec![Uint(3)]),
                reconnect + Duration::from_secs(3),
                allow,
            )
            .unwrap();
        let expired = reconnect + Duration::from_secs(5);
        registry.expire(expired);
        assert_eq!(
            registry.apply(&attach(4, owner, proof, false, false), expired, allow),
            Err(Code::SessionNotFound)
        );
    }
}
