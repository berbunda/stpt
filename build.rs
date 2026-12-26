use std::{env, fs, path::PathBuf};

fn main() {
    if env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }
    // include_str! preserves CRLF even when Rust source lines are normalized.
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    for path in [
        "src/authorization_launcher.ps1",
        "src/transport_process/start_network.ps1",
    ] {
        println!("cargo::rerun-if-changed={path}");
        let script = fs::read_to_string(path).expect("read embedded PowerShell script");
        let name = std::path::Path::new(path).file_name().unwrap();
        fs::write(out.join(name), script.replace("\r\n", "\n")).expect("write normalized script");
    }
}
