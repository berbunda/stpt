//! Typed Channel opening parameters. Stream ownership and admission stay in the transport.
#[cfg(any(windows, target_os = "linux"))]
use crate::{
    cbor::Value,
    wire::{self, Code},
};
use crate::{
    control,
    forwarding::{self, Rule, Target},
    terminal::Open,
    wire::{Failure, Message},
};

pub(crate) enum Opening {
    Terminal(Result<Open, Failure>),
    Rule(Result<Rule, Failure>),
    Flow(Result<(u64, Option<Target>), Failure>),
    Other(u64),
    InvalidEnvelope(Failure),
}

impl Opening {
    pub fn parse(m: &Message) -> Self {
        match control::channel_kind(m) {
            Ok(control::TERMINAL) => Self::Terminal(Open::from_message(m)),
            Ok(forwarding::RULE) => Self::Rule(Rule::parse(m)),
            Ok(forwarding::FLOW) => Self::Flow(forwarding::flow_parameters(m)),
            Ok(kind) => Self::Other(kind),
            Err(e) => Self::InvalidEnvelope(e),
        }
    }
    #[cfg(any(windows, target_os = "linux"))]
    pub fn into_reply(self) -> Message {
        let refusal = |kind, e: Failure| {
            Message::new(
                0,
                vec![(0, Value::Uint(kind)), (1, Value::Uint(e.code as u64))],
            )
        };
        match self {
            Self::Terminal(Ok(open)) => open.to_message(),
            Self::Rule(Ok(rule)) => {
                // The dispatcher's unsupported-address check needs the original family.
                rule.message_with_bind(rule.bind.map(|a| {
                    Target {
                        host: forwarding::Host::Ip(a.ip()),
                        port: a.port(),
                    }
                    .value()
                }))
            }
            Self::Flow(Ok((id, target))) => {
                let mut fields = vec![(0, Value::Uint(forwarding::FLOW)), (1, Value::Uint(id))];
                if let Some(t) = target {
                    fields.push((2, t.value()));
                }
                Message::new(wire::CHANNEL_OPEN, fields)
            }
            Self::Other(kind) => Message::new(wire::CHANNEL_OPEN, vec![(0, Value::Uint(kind))]),
            Self::InvalidEnvelope(_) => Message::new(wire::CHANNEL_OPEN, vec![]),
            Self::Terminal(Err(e)) => refusal(control::TERMINAL, e),
            Self::Rule(Err(e)) => refusal(forwarding::RULE, e),
            Self::Flow(Err(e)) => refusal(forwarding::FLOW, e),
        }
    }
    #[cfg(any(windows, target_os = "linux"))]
    pub fn from_reply(m: &Message) -> Result<Self, Failure> {
        let invalid = || Failure::new(Code::InternalError, "invalid worker opening reply");
        // IPC is a closed schema. The network parser has already discarded extension
        // fields. A worker cannot add routing metadata to a reply or a refusal.
        let last_field = match m.kind {
            0 => 1,
            wire::CHANNEL_OPEN => match m.field(0).and_then(Value::as_uint) {
                Some(control::TERMINAL) => 10,
                Some(forwarding::RULE) => 3,
                Some(forwarding::FLOW) => 2,
                _ => 0,
            },
            _ => return Err(invalid()),
        };
        if !m
            .body
            .iter()
            .all(|(k, _)| k.as_uint().is_some_and(|k| k <= last_field))
        {
            return Err(invalid());
        }
        if m.kind == wire::CHANNEL_OPEN {
            return Ok(Self::parse(m));
        }
        let kind = m.field(0).and_then(Value::as_uint).ok_or_else(invalid)?;
        let code = m
            .field(1)
            .and_then(Value::as_uint)
            .and_then(Code::from_value)
            .ok_or_else(invalid)?;
        let failure = Failure::new(code, "invalid Channel opening parameters");
        match (kind, code) {
            (control::TERMINAL, Code::ChannelRejected | Code::LimitExceeded) => {
                Ok(Self::Terminal(Err(failure)))
            }
            (forwarding::RULE, Code::ProtocolViolation) => Ok(Self::Rule(Err(failure))),
            (forwarding::FLOW, Code::ProtocolViolation) => Ok(Self::Flow(Err(failure))),
            _ => Err(invalid()),
        }
    }
}

#[cfg(all(test, any(windows, target_os = "linux")))]
#[test]
fn worker_reply_has_no_destination_selector() {
    let mut reply = Message::new(
        wire::CHANNEL_OPEN,
        vec![(0, Value::Uint(forwarding::FLOW)), (1, Value::Uint(4))],
    );
    assert!(matches!(
        Opening::from_reply(&reply),
        Ok(Opening::Flow(Ok((4, None))))
    ));
    reply.body.push((Value::Uint(3), Value::Uint(8)));
    assert!(matches!(Opening::from_reply(&reply),Err(f) if f.code==Code::InternalError));
    // The same unknown field from a network peer is discarded before IPC.
    let canonical = Opening::parse(&reply).into_reply();
    assert_eq!(canonical.field(3), None);
}
