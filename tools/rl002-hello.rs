// Append to src/hello.rs in a disposable copy of 0.7.33-22 only.
#[cfg(test)]
mod rl002_hello {
    use super::*;
    use crate::{files, forwarding, wire};

    fn roundtrip(m: Message) -> Message {
        Message::decode(&m.encode()).unwrap()
    }

    #[test]
    fn version_width() {
        let max = u64::from(u32::MAX);
        for n in [0, 1, WIRE_VERSION, max, max + 1, u64::MAX] {
            let mut offer = ClientHello::ours();
            let mut answer = ServerHello::answer(&offer).unwrap();
            offer.versions = vec![WIRE_VERSION, n];
            answer.version = n;
            let c = ClientHello::from_message(&roundtrip(offer.to_message()));
            let s = ServerHello::from_message(&roundtrip(answer.to_message()));
            if n <= max {
                assert_eq!(c.unwrap(), offer);
                assert_eq!(s.unwrap(), answer);
            } else {
                assert_eq!(c.unwrap_err().code, Code::ProtocolViolation);
                assert_eq!(s.unwrap_err().code, Code::ProtocolViolation);
            }
        }
    }

    #[test]
    fn offer_subsets() {
        let known = [
            (1, files::parameters(u32::MAX.into())),
            (2, files::parameters(1)),
            (3, Value::Uint(1)),
            (4, forwarding::Selection::offer().value()),
            (5, Value::Uint(1)),
            crate::cover::OFFER,
        ];
        let mut largest = 0;
        for mask in 0..64 {
            for digit in 0..16 {
                let mut offer = ClientHello::ours();
                offer.versions = vec![WIRE_VERSION, 0x0a0a0a0a + digit * 0x10101010];
                offer.capabilities = vec![(0x0a0a + digit * 0x1010, Value::Null)];
                for (i, cap) in known.iter().enumerate() {
                    if mask & (1 << i) != 0 {
                        offer.capabilities.push(cap.clone());
                    }
                }
                let bytes = offer.to_message().encode();
                largest = largest.max(bytes.len());
                wire::checked_frame(&bytes, DEFAULT_MESSAGE_LIMIT).unwrap();
                let parsed = ClientHello::from_message(&Message::decode(&bytes).unwrap()).unwrap();
                let mut plain = offer.clone();
                plain.versions.pop();
                plain.capabilities.remove(0);
                for limit in [0, 8] {
                    let reply = ServerHello::answer_with_files(&parsed, limit).unwrap();
                    assert_eq!(reply, ServerHello::answer_with_files(&plain, limit).unwrap());
                    let reply = ServerHello::from_message(&roundtrip(reply.to_message())).unwrap();
                    reply.check(&offer).unwrap();
                    for id in [1, 2, 5, 6] {
                        let expected = mask & (1 << (id - 1)) != 0 && (id != 1 || limit > 0);
                        assert_eq!(reply.capabilities.iter().any(|(k, _)| *k == id), expected);
                    }
                    assert!(reply.capabilities.iter().all(|(id, _)| matches!(id, 1 | 2 | 5 | 6)));
                }
            }
        }
        println!("1024 offers, 2048 answers, largest payload {largest}");
    }

    #[test]
    fn grease_only() {
        for digit in 0..16 {
            let version = 0x0a0a0a0a + digit * 0x10101010;
            let mut offer = ClientHello::ours();
            offer.versions = vec![version];
            offer.capabilities = vec![(0x0a0a + digit * 0x1010, files::parameters(8))];
            assert_eq!(select_version(&[version], &[version]), None);
            assert_eq!(
                ServerHello::answer_with_files(&offer, 8).unwrap_err().code,
                Code::VersionNegotiationFailed
            );
            offer.versions.push(WIRE_VERSION);
            let reply = ServerHello::answer_with_files(&offer, 8).unwrap();
            assert_eq!(reply.version, WIRE_VERSION);
            assert!(reply.capabilities.is_empty());
        }
    }

    #[test]
    fn announced_limits() {
        assert_eq!(DEFAULT_MESSAGE_LIMIT, 65535);
        for n in [0, 65534, 65535, 65536, u64::MAX] {
            let mut c = ClientHello::ours();
            let mut s = ServerHello::answer(&c).unwrap();
            c.limits.max_message = n;
            s.limits.max_message = n;
            let client = ClientHello::from_message(&roundtrip(c.to_message()));
            let server = ServerHello::from_message(&roundtrip(s.to_message()));
            if n < DEFAULT_MESSAGE_LIMIT {
                assert_eq!(client.unwrap_err().code, Code::ProtocolViolation);
                assert_eq!(server.unwrap_err().code, Code::ProtocolViolation);
            } else {
                assert_eq!(client.unwrap().limits.max_message, n);
                assert_eq!(server.unwrap().limits.max_message, n);
            }
        }
        for n in [65535, 65536] {
            assert!(wire::checked_frame(&vec![0; n], n as u64).is_ok());
            assert!(wire::checked_frame(&vec![0; n + 1], n as u64).is_err());
        }
    }
}
