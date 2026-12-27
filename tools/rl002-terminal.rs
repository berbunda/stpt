// Append to src/client.rs in a disposable copy. No changes to the shipped binary.
#[cfg(test)]
mod rl002_terminal {
    use super::*;
    use crate::wire::{DEFAULT_MESSAGE_LIMIT as LIMIT, Message};

    #[test]
    fn client_locale_allowlist() {
        // Use a child process so no other test sees the synthetic environment.
        const CHILD: &str = "RL002_ENV_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "client::rl002_terminal::client_locale_allowlist"])
                .env_clear()
                .env(CHILD, "1")
                .env("LANG", "C")
                .env("LC_TIME", "POSIX")
                .env("LC_EMPTY", "")
                .env("LANGUAGE", "excluded")
                .env("LC", "excluded")
                .env("TERM", "xterm")
                .env("RL002_PRIVATE", "excluded")
                .output()
                .unwrap();
            assert!(result.status.success(), "{result:?}");
            assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
            return;
        }
        for request in [
            interactive(None),
            exec(vec!["date".into()], false),
            exec(vec!["date".into()], true),
        ] {
            let encoded = request.to_message().encode();
            let decoded = Message::decode(&encoded).unwrap();
            let mut vars = Open::from_message(&decoded).unwrap().env;
            vars.sort();
            assert_eq!(
                vars,
                [
                    ("LANG".into(), "C".into()),
                    ("LC_EMPTY".into(), "".into()),
                    ("LC_TIME".into(), "POSIX".into()),
                ]
            );
        }
    }

    #[tokio::test]
    async fn pty_eof_is_in_band() {
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let pair = crate::files::tests::Pair::start().await;
            for cover in [false, true] {
                let (send, _recv) = pair.client.open_bi().await.unwrap();
                let (tx, inputs) = mpsc::channel(8);
                for input in [
                    Input::Eof,
                    Input::Data(vec![4]),
                    Input::Eof,
                    Input::Data(vec![0xff, 0x41]),
                ] {
                    tx.send(input).await.unwrap();
                }
                drop(tx);
                let local = LocalInput {
                    inputs,
                    escape: Escape::new(),
                };
                let mode = InputMode {
                    pty: true,
                    cover,
                    read_only: false,
                };
                let (detach, _detached) = tokio::sync::oneshot::channel();
                let (_stop, stopped) = tokio::sync::oneshot::channel();
                let task = tokio::spawn(send_input(send, local, mode, LIMIT, detach, stopped));
                let (_reply, mut rx) = pair.server.accept_bi().await.unwrap();
                let mut bytes = Vec::new();
                while let Some(message) = wire::read_message(&mut rx, LIMIT).await.unwrap() {
                    assert_ne!(message.kind, wire::TERMINAL_EOF);
                    bytes.extend_from_slice(crate::cover::data(&message, cover).unwrap());
                }
                assert_eq!(bytes, [4, 0xff, 0x41]);
                task.await.unwrap();
            }
        })
        .await
        .expect("PTY input stalled");
    }
}
