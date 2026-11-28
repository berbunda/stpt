use super::*;

fn row(id: u64, text: &str) -> Value {
    Value::Array(vec![Value::Uint(id), Value::Text(text.to_owned())])
}

#[test]
fn rh003_entire_page_validated_and_capability_checked() {
    use crate::hello::{ClientHello, ServerHello};
    let first = row(1, "line\n\u{1b}[2J");
    for (rows, more) in [
        (vec![first.clone(), row(1, "duplicate")], false),
        (vec![first.clone(), row(2, &"z".repeat(4097))], false),
        ((1..=65).map(|i| row(i, "x")).collect(), false),
        (vec![], true),
        (vec![row(2, "")], false),
    ] {
        assert!(decode(&page_result(4, rows, more), 0).is_err());
    }
    let valid = page_result(4, vec![first], false);
    let (lines, more) = decode(&valid, 0).unwrap().unwrap();
    assert!(!more);
    assert_eq!(lines[0].1.escape_default().to_string(), r"line\n\u{1b}[2J");
    assert!(decode(&valid, 1).is_err());
    for key in [2, 3] {
        let mut error = control::request_result(4, Code::SessionNotFound);
        error.body.push((Value::Uint(key), Value::Null));
        assert!(decode(&error, 0).is_err());
        let mut missing = valid.clone();
        missing.body.retain(|(k, _)| *k != Value::Uint(key));
        assert!(decode(&missing, 0).is_err());
    }
    for offered in [None, Some(Value::Bool(true)), Some(Value::Uint(1))] {
        let mut hello = ClientHello::ours();
        if let Some(v) = &offered {
            hello.capabilities.push((CAP, v.clone()));
        }
        let mut answer = ServerHello::answer(&hello).unwrap();
        assert_eq!(
            selected(&answer.capabilities),
            offered == Some(Value::Uint(1))
        );
        answer.check(&hello).unwrap();
        answer.capabilities.retain(|(k, _)| *k != CAP);
        answer.capabilities.push((CAP, Value::Uint(2)));
        assert!(answer.check(&hello).is_err());
    }
}
#[test]
fn rh003_retention_intake_and_message_boundaries() {
    let h = Service::review();
    let id = SessionId::generate();
    assert!(!h.register("a", id));
    let policy = Policy {
        disclosed_collect_accounts: ["a".into()].into(),
        read_accounts: ["a".into()].into(),
    };
    h.apply(policy.clone());
    assert!(h.register("a", id));
    let g = h.generation("a").unwrap();
    for bad in [&[][..], &[255], &vec![0; 4097]] {
        assert!(!h.report("a", id, g, bad));
    }
    assert!(!h.report("b", id, g, b"other"));
    for _ in 0..65 {
        assert!(h.report("a", id, g, b"x"));
    }
    let page = |after, limit| h.page("a", id, 7, after, limit).unwrap().0;
    let first = page(0, u64::MAX);
    assert_eq!(decode(&first, 0).unwrap().unwrap().0.len(), 64);
    assert_eq!(first.field(3), Some(&Value::Bool(true)));
    assert_eq!(
        decode(&page(64, u64::MAX), 64).unwrap().unwrap(),
        (vec![(65, "x")], false)
    );
    for n in [1, 23, 24, 63] {
        let exact = page_result(7, (1..=n).map(|i| row(i, "x")).collect(), true)
            .encode()
            .len() as u64;
        assert_eq!(
            decode(&page(0, exact), 0).unwrap().unwrap().0.len(),
            n as usize
        );
        if n > 1 {
            assert_eq!(
                decode(&page(0, exact - 1), 0).unwrap().unwrap().0.len(),
                n as usize - 1
            );
        }
    }
    for e in &mut h.index.lock().unwrap().books.get_mut(&id).unwrap().entries {
        e.created -= AGE;
    }
    h.apply(Policy::default());
    h.apply(policy);
    assert!(!h.report("a", id, g, b"old"));
    let g = h.generation("a").unwrap();
    for _ in 0..70 {
        assert!(h.report("a", id, g, &vec![b'p'; 4096]));
    }
    let p = page(64, 65535);
    let (rows, more) = decode(&p, 64).unwrap().unwrap();
    assert!(p.encode().len() <= 65535 && more && rows.len() == 15 && rows[0].0 > 65);
    let i = h.index.lock().unwrap();
    let b = &i.books[&id];
    assert!(b.bytes <= 256 * 1024);
    let stored = b.entries.back().unwrap().clone();
    assert!(!stored.data.windows(32).any(|w| w == [b'p'; 32]));
    drop(i);
    assert!(
        Service::review()
            .vault
            .transform(false, &binding(id, stored.id), &stored.data)
            .is_err()
    );
    let permits: Vec<_> = (0..4).map(|_| h.intake("a").unwrap()).collect();
    assert!(h.intake("a").is_none());
    drop(permits);
    assert!(h.intake("a").is_some());
    h.remove(id);
    assert!(!h.report("a", id, g, b"late"));
}
