//! Retired Ed25519 hardware credentials must fail locally.
fn main() {
    for args in [
        ["keygen", "--fido-device", "dummy"],
        ["sessions", "--fido-device", "dummy"],
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_stpt"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("--fido-device"));
    }
}
