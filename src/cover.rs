//! PJ005 fixed-rate PTY traffic. Only the data prefix reaches the terminal.
use crate::{
    cbor::Value,
    wire::{Failure, Message},
};
use tokio::time::{Duration, Instant};

pub const CAP: u64 = 6;
pub const OFFER: (u64, Value) = (CAP, Value::Bool(true));
pub const CELL: u64 = 0x4040;
pub const MAX: usize = 254;
const PERIOD: Duration = Duration::from_millis(20);

pub fn selected(caps: &crate::hello::Capabilities) -> bool {
    caps.contains(&OFFER)
}

pub fn cell(data: &[u8]) -> Message {
    assert!(data.len() <= MAX);
    let mut field = vec![0; MAX + 1];
    field[0] = data.len() as u8;
    field[1..][..data.len()].copy_from_slice(data);
    Message::new(CELL, vec![(0, Value::Bytes(field))])
}

pub fn bytes(message: &Message) -> Result<&[u8], Failure> {
    if let Some(Value::Bytes(field)) = message.field(0)
        && field.len() == MAX + 1
    {
        let n = usize::from(field[0]);
        if n <= MAX && field[1 + n..].iter().all(|&b| b == 0) {
            return Ok(&field[1..1 + n]);
        }
    }
    Err(Failure::violation("invalid TERMINAL_CELL"))
}

pub fn data(message: &Message, covered: bool) -> Result<&[u8], Failure> {
    match (message.kind, covered) {
        (CELL, true) => bytes(message),
        (crate::wire::TERMINAL_DATA, false) => crate::terminal::data_of(message),
        _ => Err(Failure::violation("wrong terminal data mode")),
    }
}

/// Advance only after a completed write. Missed slots never build up credit.
pub struct Clock(Instant);

impl Clock {
    pub fn new() -> Self {
        Self(Instant::now() + PERIOD)
    }
    pub async fn tick(&self) {
        tokio::time::sleep_until(self.0).await;
    }
    pub fn sent(&mut self, now: Instant) {
        let late = now.saturating_duration_since(self.0);
        let phase = late.as_nanos() % PERIOD.as_nanos();
        self.0 = now + (PERIOD - Duration::from_nanos(phase as u64));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        hello::{ClientHello, ServerHello},
        terminal::{Open, SessionId},
        wire,
    };

    #[test]
    fn rj005_negotiation_and_open() {
        let mut offer = ClientHello::ours();
        let mut answer = ServerHello::answer(&offer).unwrap();
        assert!(!selected(&answer.capabilities));
        answer.capabilities.push(OFFER);
        assert!(answer.check(&offer).is_err());
        offer.capabilities.push((CAP, Value::Uint(1)));
        assert!(!selected(
            &ServerHello::answer(&offer).unwrap().capabilities
        ));
        assert!(answer.check(&offer).is_err());
        offer.capabilities.pop();
        offer.capabilities.push(OFFER);
        let mut answer = ServerHello::answer(&offer).unwrap();
        assert!(selected(&answer.capabilities));
        answer.check(&offer).unwrap();
        answer.capabilities = vec![(CAP, Value::Bool(false))];
        assert!(answer.check(&offer).is_err());

        let mut open = Open {
            cover: true,
            ..Default::default()
        };
        assert!(Open::from_message(&open.to_message()).is_err());
        open.session = Some(SessionId([5; 16]));
        open.resume = Some(17);
        open.takeover = Some(true);
        assert_eq!(Open::from_message(&open.to_message()).unwrap(), open);
        #[cfg(any(windows, target_os = "linux"))]
        {
            use crate::channel_open::Opening;
            let reply = Opening::parse(&open.to_message()).into_reply();
            assert!(matches!(Opening::from_reply(&reply),Ok(Opening::Terminal(Ok(o))) if o==open));
        }
        open.read_only = Some(true);
        assert!(Open::from_message(&open.to_message()).is_err());
    }

    #[test]
    fn rj005_encoding_and_clock() {
        for n in 0..=MAX {
            let raw = vec![0xff; n];
            let message = cell(&raw);
            let payload = message.encode();
            assert_eq!(wire::frame(&payload).len(), 265);
            assert_eq!(
                data(&Message::decode(&payload).unwrap(), true).unwrap(),
                raw
            );
            assert!(data(&message, false).is_err());
            #[cfg(any(windows, target_os = "linux"))]
            {
                use crate::channel_data::{decode_record, unpack};
                assert_eq!(
                    data(&unpack(&decode_record(&payload).unwrap()).unwrap(), true).unwrap(),
                    raw
                );
            }
        }
        assert!(data(&crate::terminal::data(wire::TERMINAL_DATA, b"x"), true).is_err());
        for bad in [
            vec![],
            vec![0; 254],
            vec![0; 256],
            vec![255; 255],
            vec![1; 255],
        ] {
            let message = Message::new(CELL, vec![(0, Value::Bytes(bad))]);
            assert!(data(&message, true).is_err());
        }
        let start = Instant::now();
        for pattern in 0..4 {
            let mut clock = Clock(start + PERIOD);
            let mut total = 0;
            for tick in 1..=500 {
                let t = start + PERIOD * tick;
                assert_eq!(clock.0, t);
                let n = match pattern {
                    0 => 0,
                    1 => usize::from(tick % 7 == 3),
                    2 => usize::from(tick % 11 == 1),
                    _ => MAX,
                };
                total += wire::frame(&cell(&vec![1; n]).encode()).len();
                clock.sent(t);
            }
            assert_eq!(total, 132500);
            clock.sent(start + Duration::from_millis(10117));
            assert_eq!(clock.0, start + Duration::from_millis(10120));
        }
    }
}
