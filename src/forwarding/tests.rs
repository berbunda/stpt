use super::*;
#[test]
fn negotiation_does_not_widen_authority() {
    let offer = vec![(CAP, Selection::offer().value())];
    assert!(check(&offer, &offer).is_ok());
    for modes in [vec![1, 1], vec![], vec![4]] {
        let mut s = Selection::offer();
        s.modes = modes;
        assert!(check(&vec![(CAP, s.value())], &offer).is_err())
    }
    let mut s = Selection::offer();
    s.flows += 1;
    assert!(check(&vec![(CAP, s.value())], &offer).is_err());
    assert!(check(&offer, &vec![]).is_err());
}
#[test]
fn addresses_and_rules_are_strict() {
    for s in ["a b:80", "a..b:80", "-a:80", "a:0", "[::1%3]:80", "é.fr:80"] {
        assert!(s.parse::<Target>().is_err(), "{s}")
    }
    for s in ["127.0.0.1:22", "[::1]:22", "Example.COM.:443"] {
        let t = s.parse::<Target>().unwrap();
        assert_eq!(Target::parse(&t.value(), false).unwrap(), t)
    }
    assert!(
        !"[::ffff:127.0.0.1]:22"
            .parse::<Target>()
            .unwrap()
            .value()
            .as_array()
            .unwrap()
            .is_empty()
    );
    let t = "localhost:22".parse::<Target>().unwrap();
    assert!(
        Rule::parse(
            &Rule {
                mode: 2,
                target: Some(t),
                bind: Some("127.0.0.1:0".parse().unwrap())
            }
            .message()
        )
        .is_err()
    );
    assert!(Target::parse(&socket_value("127.0.0.1:0".parse().unwrap()), false).is_err());
}
#[test]
fn policy_denies_by_default_and_normalizes_candidates() {
    let config: Config = toml::from_str(
        r#"[accounts.alice]
local=true
names=["db.example"]
targets=[{network="127.0.0.0/8",ports=[5432]}]
binds=[{network="::1/128"}]
"#,
    )
    .unwrap();
    let p = &config.accounts["alice"];
    assert!(p.target(&"127.1.2.3:5432".parse().unwrap()));
    assert!(!p.target(&"127.1.2.3:80".parse().unwrap()));
    assert!(!p.target(&"db.other:5432".parse().unwrap()));
    assert!(!p.targets[0].allows("10.0.0.1:5432".parse().unwrap()));
    assert!(p.targets[0].allows("[::ffff:127.0.0.1]:5432".parse().unwrap()));
    assert!(!Policy::default().target(&"127.0.0.1:22".parse().unwrap()));
    assert!(toml::from_str::<Config>("[accounts.x]\nlocla=true").is_err());
}
#[test]
fn forward_connected_status_and_socket_fields() {
    use crate::wire::Code;
    use Value::{Array, Bool, Bytes, Text, Uint};
    for endpoint in ["127.0.0.1:1", "[::1]:65535"] {
        let endpoint = endpoint.parse().unwrap();
        let mut reply = Status::Ok.reply(CONNECTED, Some(endpoint));
        reply.body.push((Uint(99), Bool(true)));
        assert_eq!(
            outcome(&reply, CONNECTED, true).unwrap(),
            (Status::Ok, Some(endpoint))
        );
    }
    let bound = socket_value("127.0.0.1:4321".parse().unwrap());
    for (status, expected) in [(1, Status::Denied), (u64::MAX, Status::Failed)] {
        let mut reply = Message::new(CONNECTED, vec![(0, Uint(status))]);
        assert_eq!(outcome(&reply, CONNECTED, true).unwrap(), (expected, None));
        reply.body.push((Uint(1), bound.clone()));
        assert_eq!(
            outcome(&reply, CONNECTED, true).unwrap_err().code,
            Code::ProtocolViolation
        );
    }
    for fields in [
        vec![(1, bound.clone())],
        vec![(0, Bool(false)), (1, bound)],
        vec![(0, Uint(0))],
    ] {
        assert_eq!(
            outcome(&Message::new(CONNECTED, fields), CONNECTED, true)
                .unwrap_err()
                .code,
            Code::ProtocolViolation
        );
    }
    for malformed in [
        Bool(true),
        Array(vec![]),
        Array(vec![Uint(1), Bytes(vec![127, 0, 0, 1]), Uint(80)]),
        Array(vec![
            Array(vec![Text("1".into()), Bytes(vec![127, 0, 0, 1])]),
            Uint(80),
        ]),
        Array(vec![
            Array(vec![Uint(1), Text("127.0.0.1".into())]),
            Uint(80),
        ]),
        Array(vec![Array(vec![Uint(1), Bytes(vec![127; 3])]), Uint(80)]),
        Array(vec![Array(vec![Uint(2), Bytes(vec![0; 15])]), Uint(80)]),
        Array(vec![
            Array(vec![Uint(3), Text("localhost".into())]),
            Uint(80),
        ]),
        Array(vec![
            Array(vec![Uint(1), Bytes(vec![127, 0, 0, 1])]),
            Text("80".into()),
        ]),
        Array(vec![
            Array(vec![Uint(1), Bytes(vec![127, 0, 0, 1])]),
            Uint(65536),
        ]),
        socket_value("127.0.0.1:0".parse().unwrap()),
        socket_value("0.0.0.0:80".parse().unwrap()),
    ] {
        let reply = Message::new(CONNECTED, vec![(0, Uint(0)), (1, malformed)]);
        assert_eq!(
            outcome(&reply, CONNECTED, true).unwrap_err().code,
            Code::ProtocolViolation
        );
    }
}

#[test]
fn reply_validation_and_network_edges() {
    assert!(outcome(&Status::Denied.reply(CONNECTED, None), CONNECTED, true).is_ok());
    assert!(outcome(&Status::Ok.reply(CONNECTED, None), CONNECTED, true).is_err());
    assert!(
        outcome(
            &Status::Denied.reply(READY, Some("127.0.0.1:1".parse().unwrap())),
            READY,
            false
        )
        .is_err()
    );
    assert!(
        "0.0.0.0/0"
            .parse::<Net>()
            .unwrap()
            .contains("10.1.2.3".parse().unwrap())
    );
    assert!(
        !"::/0"
            .parse::<Net>()
            .unwrap()
            .contains("127.0.0.1".parse().unwrap())
    );
    assert!("::/129".parse::<Net>().is_err());
}
