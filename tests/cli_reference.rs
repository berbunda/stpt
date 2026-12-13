mod common;

use common::{dir, stderr, stdout, stpt};

#[test]
fn manuals_cover_nested_commands_and_refuse_existing_directories() {
    let pages = dir("cli-reference").join("man1");
    let args = ["man", pages.to_str().unwrap()];
    let out = stpt(&args);
    assert!(out.status.success(), "{}", stderr(&out));
    for name in [
        "stpt",
        "stpt-connect",
        "stpt-trust-list",
        "stpt-completions",
    ] {
        let page = std::fs::read_to_string(pages.join(format!("{name}.1"))).unwrap();
        assert!(page.contains(&format!(".TH {name} 1")));
        assert!(page.contains(env!("CARGO_PKG_VERSION")));
    }
    assert_eq!(pages.join("stpt-audit-collector.1").exists(), cfg!(windows));
    assert!(!stpt(&args).status.success());
}

#[test]
fn completions_include_commands_and_options() {
    for shell in ["bash", "elvish", "fish", "powershell", "zsh"] {
        let out = stpt(&["completions", shell]);
        assert!(out.status.success(), "{}", stderr(&out));
        let script = stdout(&out);
        for token in ["stpt", "connect", "terminal-cover"] {
            assert!(script.contains(token), "{shell}: missing {token}");
        }
    }
    assert_eq!(stpt(&["completions", "unknown"]).status.code(), Some(2));
}
