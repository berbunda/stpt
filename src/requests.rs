//! Session requests on the Server (Unix and Windows; PROTOCOL.md §8.4, §15.6, §15.9, §15.10).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cbor::Value;
use crate::control;
use crate::listing::{self, EXITED, Listed, ListedAttachment, RUNNING, TERMINATING};
use crate::session::{Session, State, Store};
use crate::terminal::SessionId;
use crate::wire::{Code, Failure, Message, SESSION_DETACH, SESSION_LIST, SESSION_TERMINATE};

/// A request read from the control stream, validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    History {
        session: SessionId,
        after: u64,
    },
    List {
        only: Option<SessionId>,
        after: Option<SessionId>,
    },
    Terminate {
        session: SessionId,
        force: bool,
    },
    Detach {
        session: SessionId,
        attachment: Option<u64>,
    },
}

/// Parses a request whose type and ID were checked; a malformed one is a protocol
/// violation (§0.2).
pub fn parse(message: &Message) -> Result<Request, Failure> {
    let invalid = || Failure::violation(format!("request type {}: invalid body", message.kind));
    let optional_id = |key| match message.field(key) {
        None => Ok(None),
        Some(value) => listing::session_id(value).map(Some).ok_or_else(invalid),
    };
    let session = || optional_id(1)?.ok_or_else(invalid);
    match message.kind {
        crate::wire::SESSION_HISTORY => Ok(Request::History {
            session: session()?,
            after: match message.field(2) {
                None => 0,
                Some(v) => v.as_uint().ok_or_else(invalid)?,
            },
        }),
        SESSION_LIST => Ok(Request::List {
            only: optional_id(1)?,
            after: optional_id(2)?,
        }),
        SESSION_TERMINATE => Ok(Request::Terminate {
            session: session()?,
            force: match message.field(2) {
                None => false,
                Some(Value::Bool(force)) => *force,
                Some(_) => return Err(invalid()),
            },
        }),
        SESSION_DETACH => Ok(Request::Detach {
            session: session()?,
            attachment: match message.field(2) {
                None => None,
                Some(Value::Uint(id)) => Some(*id),
                Some(_) => return Err(invalid()),
            },
        }),
        kind => Err(Failure::violation(format!("request type {kind} unknown"))),
    }
}

/// What a request runs against: the Sessions of the Connection's Account.
pub struct Context {
    pub audit: crate::audit::Context,
    pub store: Arc<Store>,
    pub account: String,
    /// Message size limit of the Client, for paging the list.
    pub peer_limit: u64,
}

/// Runs a request; returns its REQUEST_RESULT.
pub async fn handle(id: u64, request: Request, context: &Context) -> Message {
    let (audit, event) = audit_context(&request, context);
    let op = crate::audit::reference();
    if matches!(request, Request::List { .. }) {
        if !audit.admit(op, event).await {
            return control::request_result(id, Code::InternalError);
        }
    } else {
        audit.event(op, event, "requested", 0);
    }
    let response = execute(id, request, context).await;
    let code = response
        .field(1)
        .and_then(Value::as_uint)
        .unwrap_or(Code::InternalError as u64);
    audit.event(
        op,
        event,
        if code == 0 { "completed" } else { "refused" },
        code,
    );
    response
}

pub fn audit_context(
    request: &Request,
    context: &Context,
) -> (crate::audit::Context, &'static str) {
    let mut audit = context.audit.clone();
    let event = match request {
        Request::History { session, .. } => {
            audit.session = Some(*session);
            "history.read"
        }
        Request::List { only, .. } => {
            audit.session = *only;
            "session.list"
        }
        Request::Terminate { session, .. } => {
            audit.session = Some(*session);
            "session.terminate"
        }
        Request::Detach {
            session,
            attachment,
        } => {
            audit.session = Some(*session);
            audit.attachment = *attachment;
            "session.detach"
        }
    };
    if let Some(id) = audit.session {
        match context.store.get(&context.account, id) {
            None => {
                audit.session = None;
                audit.attachment = None;
            }
            Some(s) if audit.attachment.is_some() => {
                audit.attachment = audit
                    .attachment
                    .filter(|id| s.attachments().iter().any(|a| a.id == *id));
            }
            _ => {}
        }
    }
    (audit, event)
}
async fn execute(id: u64, request: Request, context: &Context) -> Message {
    let failed = |code| control::request_result(id, code);
    let session = |session| context.store.get(&context.account, session);
    match request {
        Request::History { .. } => unreachable!("history uses the guarded control writer"),
        Request::List {
            only: Some(only),
            after,
        } => match session(only) {
            Some(_) if after.is_some_and(|cursor| only <= cursor) => {
                listing::list_result(id, Vec::new(), false)
            }
            Some(session) => listing::list_result(id, vec![listed(&session).to_value()], false),
            None => failed(Code::SessionNotFound),
        },
        Request::List { only: None, after } => list(id, after, context),
        Request::Terminate {
            session: target,
            force,
        } => match session(target) {
            Some(session) => {
                tracing::info!(session = %target, force, "termination requested");
                session.terminate(&context.store, force).await;
                failed(Code::NoError)
            }
            None => failed(Code::SessionNotFound),
        },
        Request::Detach {
            session: target,
            attachment,
        } => match session(target) {
            None => failed(Code::SessionNotFound),
            Some(session) => match attachment {
                Some(attachment) if !session.end_attachment(attachment, Code::NoError) => {
                    failed(Code::AttachmentNotFound)
                }
                Some(_) => failed(Code::NoError),
                None => {
                    session.end_all_attachments();
                    failed(Code::NoError)
                }
            },
        },
    }
}

/// One page of the list: as many Sessions after `after` as fit the Client's
/// message size limit (§15.10).
fn list(id: u64, after: Option<SessionId>, context: &Context) -> Message {
    let sessions = context.store.list(&context.account);
    let visible = sessions
        .iter()
        .filter(|s| s.state() != State::Terminated)
        .map(|s| (s.id, s));
    list_page(id, after, context.peer_limit, visible, |s| {
        listed(s).to_value()
    })
}

fn list_page<T>(
    id: u64,
    after: Option<SessionId>,
    limit: u64,
    sessions: impl Iterator<Item = (SessionId, T)>,
    encode_entry: impl Fn(T) -> Value,
) -> Message {
    let mut entries = Vec::new();
    let mut remaining = sessions
        .filter(|(sid, _)| after.is_none_or(|a| *sid > a))
        .peekable();
    while let Some((_, session)) = remaining.next() {
        entries.push(encode_entry(session));
        let size = listing::list_result(id, entries.clone(), remaining.peek().is_some())
            .encode()
            .len();
        if size as u64 > limit {
            entries.pop();
            return listing::list_result(id, entries, true);
        }
    }
    listing::list_result(id, entries, false)
}

fn unix_time(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The list entry of a Session (§15.10).
fn listed(session: &Session) -> Listed {
    let (state, exit) = match session.state() {
        State::Running => (RUNNING, None),
        State::Exited(exit) => (EXITED, Some(exit)),
        State::Terminating | State::Terminated => (TERMINATING, None),
    };
    let attachments = session.attachments().into_iter().map(|a| ListedAttachment {
        id: a.id,
        attached: unix_time(a.info.attached),
        key: a.info.key.key,
        label: a.info.key.label,
        read_only: a.read_only,
        active: a.active,
        address: Some(crate::transport_process::remote(&a.info.connection)),
    });
    Listed {
        id: session.id,
        name: session.name.clone(),
        state,
        created: unix_time(session.created),
        key: session.creator.key,
        label: session.creator.label.clone(),
        pty: session.pty(),
        command: session.command.clone(),
        exit,
        removal: session.removal().map(unix_time),
        attachments: attachments.collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_list_pages_at_encoded_result_limit() {
        let sessions = [1, 2, 3].map(|n| Listed {
            id: SessionId([n; 16]),
            name: None,
            state: RUNNING,
            created: 0,
            key: [0; 32],
            label: None,
            pty: false,
            command: None,
            exit: None,
            removal: None,
            attachments: Vec::new(),
        });
        let result_size = |rows: &[Listed], more| {
            listing::list_result(1, rows.iter().map(Listed::to_value).collect(), more)
                .encode()
                .len() as u64
        };
        let read_page = |id, cursor, limit| {
            let result = list_page(
                id,
                cursor,
                limit,
                sessions.iter().map(|s| (s.id, s)),
                Listed::to_value,
            );
            let bytes = result.encode();
            assert!(bytes.len() as u64 <= limit);
            let decoded = Message::decode(&bytes).unwrap();
            assert_eq!(decoded.kind, crate::wire::REQUEST_RESULT);
            assert_eq!(control::request_id(&decoded), Ok(id));
            assert_eq!(decoded.field(1), Some(&Value::Uint(0)));
            listing::list_of(&decoded, cursor).unwrap()
        };
        let limit = result_size(&sessions[..2], true);
        assert!(result_size(&sessions, false) > limit);
        let (first, more) = read_page(1, None, limit);
        assert_eq!(first, sessions[..2]);
        assert!(more);
        let (last, more) = read_page(2, Some(first.last().unwrap().id), limit);
        assert_eq!(last, sessions[2..]);
        assert!(!more);

        let exact = result_size(&sessions, false);
        assert_eq!(read_page(1, None, exact), (sessions.to_vec(), false));
        assert_eq!(
            read_page(1, None, exact - 1),
            (sessions[..2].to_vec(), true)
        );
    }

    #[test]
    fn session_list_wire_fields() {
        let decode = |fields| -> Result<_, Failure> {
            let m = Message::decode(&Message::new(SESSION_LIST, fields).encode()).unwrap();
            Ok((control::request_id(&m)?, parse(&m)?))
        };
        let only_id = SessionId([0xff; 16]);
        let cursor = SessionId([0; 16]);
        for only in [None, Some(only_id)] {
            for after in [None, Some(cursor)] {
                let mut fields = vec![(0, Value::Uint(u64::MAX)), (99, Value::Null)];
                if only.is_some() {
                    fields.push((1, Value::Bytes(only_id.0.to_vec())));
                }
                if after.is_some() {
                    fields.push((2, Value::Bytes(cursor.0.to_vec())));
                }
                assert_eq!(
                    decode(fields),
                    Ok((u64::MAX, Request::List { only, after }))
                );
            }
        }
        for fields in [vec![], vec![(0, Value::Nint(0))]] {
            assert_eq!(decode(fields).unwrap_err().code, Code::ProtocolViolation);
        }
        for key in [1, 2] {
            for value in [
                Value::Null,
                Value::Uint(0),
                Value::Text("0".repeat(32)),
                Value::Bytes(vec![0; 15]),
                Value::Bytes(vec![0; 17]),
            ] {
                let fields = vec![(0, Value::Uint(0)), (key, value)];
                assert_eq!(decode(fields).unwrap_err().code, Code::ProtocolViolation);
            }
        }
    }

    #[test]
    fn requests_are_parsed() {
        let id = SessionId([4; 16]);
        let cases = [
            (
                listing::list_request(1, None, Some(id)),
                Request::List {
                    only: None,
                    after: Some(id),
                },
            ),
            (
                listing::terminate_request(2, id, true),
                Request::Terminate {
                    session: id,
                    force: true,
                },
            ),
            (
                listing::detach_request(3, id, Some(7)),
                Request::Detach {
                    session: id,
                    attachment: Some(7),
                },
            ),
        ];
        for (message, request) in cases {
            assert_eq!(parse(&message), Ok(request));
        }
        let no_session = Message::new(SESSION_TERMINATE, vec![(0, Value::Uint(1))]);
        assert!(parse(&no_session).is_err());
        let short_id = Message::new(
            SESSION_DETACH,
            vec![(0, Value::Uint(1)), (1, Value::Bytes(vec![1; 15]))],
        );
        assert!(parse(&short_id).is_err());
    }
}
