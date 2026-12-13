use crate::wire::{self, Failure, Message, StreamError};
#[cfg(any(windows, target_os = "linux"))]
use crate::{
    cbor::Value,
    connection_worker::{Operation, Parser},
};

/// Cloned only from the authenticated Connection that owns this Channel.
#[derive(Clone, Debug, Default)]
pub(crate) struct Codec {
    #[cfg(any(windows, target_os = "linux"))]
    pub worker: Option<Parser>,
}

impl Codec {
    pub async fn read(
        &self,
        recv: &mut quinn::RecvStream,
        limit: u64,
    ) -> Result<Option<Message>, StreamError> {
        let Some(bytes) = wire::read_payload(recv, limit).await? else {
            return Ok(None);
        };
        Ok(Some(self.decode(bytes).await?))
    }

    pub async fn decode(&self, bytes: Vec<u8>) -> Result<Message, Failure> {
        #[cfg(any(windows, target_os = "linux"))]
        if let Some(worker) = &self.worker {
            return unpack(&worker.request(Operation::Decode, bytes).await?);
        }
        Message::decode(&bytes)
    }

    pub async fn encode(&self, message: &Message) -> Result<Vec<u8>, Failure> {
        #[cfg(any(windows, target_os = "linux"))]
        if let Some(worker) = &self.worker {
            return worker.request(Operation::Encode, pack(message)).await;
        }
        Ok(message.encode())
    }

    pub async fn write(
        &self,
        send: &mut quinn::SendStream,
        message: &Message,
        limit: u64,
    ) -> Result<(), StreamError> {
        let payload = self.encode(message).await?;
        wire::write_payload(send, &payload, limit).await
    }
}

/// Validate stateless Channel data fields inside the sandbox. Operations and
/// offsets relative to prior frames are checked by the owner of the resource.
#[cfg(any(windows, target_os = "linux"))]
pub(super) fn decode_record(payload: &[u8]) -> Result<Vec<u8>, Failure> {
    use crate::file_protocol as file;
    let mut message = Message::decode(payload)?;
    let key = match message.kind {
        crate::cover::CELL => {
            crate::cover::bytes(&message)?;
            0
        }
        wire::TERMINAL_DATA | wire::TERMINAL_STDERR => {
            crate::terminal::data_of(&message)?;
            0
        }
        file::DATA | crate::reverse::DATA | crate::forwarding::DATA => {
            let key = match message.kind {
                file::DATA => {
                    file::uint(&message, 0)?;
                    file::size(&message, 1)?;
                    2
                }
                crate::reverse::DATA => {
                    file::size(&message, 0)?;
                    1
                }
                _ => 0,
            };
            if !matches!(message.field(key), Some(Value::Bytes(chunk)) if (1..=file::MAX_CHUNK).contains(&chunk.len()))
            {
                return Err(Failure::violation("invalid Channel data chunk"));
            }
            key
        }
        _ => return Ok(pack(&message)),
    };
    message
        .body
        .retain(|(k, _)| matches!(k, Value::Uint(n) if *n <= key));
    Ok(pack(&message))
}

// The IPC record is a length-prefixed message containing metadata, followed by raw
// Channel bytes. The data slot in the metadata is empty. Stateful checks (offset,
// Attachment mode and forwarding rule lifetime) still guard the resource owner.
#[cfg(any(windows, target_os = "linux"))]
fn data_key(kind: u64) -> Option<u64> {
    match kind {
        wire::TERMINAL_DATA
        | wire::TERMINAL_STDERR
        | crate::cover::CELL
        | crate::forwarding::DATA => Some(0),
        crate::file_protocol::DATA => Some(2),
        crate::reverse::DATA => Some(1),
        0x401a => Some(4), // client.mount reply carrying file contents
        _ => None,
    }
}

#[cfg(any(windows, target_os = "linux"))]
pub(super) fn pack(message: &Message) -> Vec<u8> {
    let key = data_key(message.kind).map(Value::Uint);
    let mut data = &[][..];
    let body = message
        .body
        .iter()
        .map(|(k, v)| {
            if key.as_ref() == Some(k)
                && let Value::Bytes(bytes) = v
            {
                data = bytes;
                (k.clone(), Value::Bytes(Vec::new()))
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect();
    let metadata = Message {
        kind: message.kind,
        body,
    }
    .encode();
    let mut record = Vec::with_capacity(4 + metadata.len() + data.len());
    record.extend_from_slice(&(metadata.len() as u32).to_be_bytes());
    record.extend(metadata);
    record.extend_from_slice(data);
    record
}

#[cfg(any(windows, target_os = "linux"))]
pub(super) fn unpack(record: &[u8]) -> Result<Message, Failure> {
    let invalid = || Failure::violation("invalid Channel worker record");
    let (header, rest) = record.split_first_chunk::<4>().ok_or_else(invalid)?;
    let (metadata, data) = rest
        .split_at_checked(u32::from_be_bytes(*header) as usize)
        .ok_or_else(invalid)?;
    let mut message = Message::decode(metadata)?;
    if !data.is_empty() {
        let key = Value::Uint(data_key(message.kind).ok_or_else(invalid)?);
        let Some((_, Value::Bytes(slot))) = message.body.iter_mut().find(|(k, _)| *k == key) else {
            return Err(invalid());
        };
        if !slot.is_empty() {
            return Err(invalid());
        }
        slot.extend_from_slice(data);
    }
    Ok(message)
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn terminal_data_in_both_directions_at_frame_boundaries() {
        use crate::terminal;
        use wire::{Code, DEFAULT_MESSAGE_LIMIT as LIMIT, TERMINAL_DATA};

        let pair = crate::files::tests::Pair::start().await;
        let (mut client_send, mut client_recv) = pair.client.open_bi().await.unwrap();
        let one = terminal::data(TERMINAL_DATA, &[0xff]);
        wire::write_message(&mut client_send, &one, LIMIT)
            .await
            .unwrap();
        let (mut server_send, mut server_recv) = pair.server.accept_bi().await.unwrap();

        // A two-byte CBOR length for the byte string makes this envelope seven bytes.
        let maximum = LIMIT as usize - 7;
        for (send, recv, input) in [
            (&mut client_send, &mut server_recv, true),
            (&mut server_send, &mut client_recv, false),
        ] {
            if !input {
                wire::write_message(send, &one, LIMIT).await.unwrap();
            }
            for size in [1, maximum - 1, maximum] {
                let bytes: Vec<_> = (0..size).map(|i| 0xff - i as u8).collect();
                if size > 1 {
                    let message = terminal::data(TERMINAL_DATA, &bytes);
                    assert_eq!(message.encode().len(), size + 7);
                    wire::write_message(send, &message, LIMIT).await.unwrap();
                }
                let payload = wire::read_payload(recv, LIMIT).await.unwrap().unwrap();
                let message = if input {
                    unpack(&decode_record(&payload).unwrap()).unwrap()
                } else {
                    Message::decode(&payload).unwrap()
                };
                assert_eq!(message.kind, TERMINAL_DATA);
                assert_eq!(terminal::data_of(&message).unwrap(), bytes);
            }
            for fields in [
                vec![],
                vec![(0, Value::Bytes(vec![]))],
                vec![(0, Value::Text("x".into()))],
            ] {
                let invalid = Message::new(TERMINAL_DATA, fields);
                wire::write_message(send, &invalid, LIMIT).await.unwrap();
                let payload = wire::read_payload(recv, LIMIT).await.unwrap().unwrap();
                let error = if input {
                    decode_record(&payload).unwrap_err()
                } else {
                    terminal::data_of(&Message::decode(&payload).unwrap()).unwrap_err()
                };
                assert_eq!(error.code, Code::ProtocolViolation);
            }
            let oversized = terminal::data(TERMINAL_DATA, &vec![0; maximum + 1]).encode();
            assert_eq!(oversized.len() as u64, LIMIT + 1);
            send.write_all(&wire::frame(&oversized)).await.unwrap();
            assert!(matches!(wire::read_payload(recv, LIMIT).await,
                Err(StreamError::Failure(f)) if f.code == Code::LimitExceeded));
        }
    }

    #[test]
    fn channel_record_separates_bulk_bytes_and_checks_the_envelope() {
        let data = vec![0x81; crate::file_protocol::MAX_CHUNK];
        for (kind, key) in [
            (wire::TERMINAL_DATA, 0),
            (wire::TERMINAL_STDERR, 0),
            (crate::forwarding::DATA, 0),
            (crate::file_protocol::DATA, 2),
            (crate::reverse::DATA, 1),
        ] {
            let mut fields: Vec<_> = (0..key).map(|i| (i, Value::Uint(42))).collect();
            fields.push((key, Value::Bytes(data.clone())));
            let clean = Message::new(kind, fields.clone());
            fields.push((42, Value::Text("ignored".into())));
            let record = decode_record(&Message::new(kind, fields).encode()).unwrap();
            assert!(record.ends_with(&data));
            assert_eq!(unpack(&record).unwrap(), clean);
            assert!(decode_record(&Message::new(kind, vec![]).encode()).is_err());
        }
        assert!(unpack(&[0xff; 4]).is_err());
        let mut control = pack(&Message::new(wire::TERMINAL_EOF, vec![]));
        control.push(1);
        assert!(unpack(&control).is_err());
        let oversize = Message::new(
            crate::forwarding::DATA,
            vec![(0, Value::Bytes(vec![0; data.len() + 1]))],
        );
        assert!(decode_record(&oversize.encode()).is_err());
    }
}
