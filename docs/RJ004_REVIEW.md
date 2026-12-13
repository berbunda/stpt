# RJ004 Linux sandbox checks

On 2026-12-12, the Ubuntu VM ran STPT 0.7.28-1 on kernel 7.0.0-48-generic with Rust 1.100.1. The source, tests, vendored dependencies and Cargo files matched the Windows working tree by SHA-256.

`cargo test --offline --locked --tests --no-fail-fast` passed. The main test binary reported 399 passed and 9 ignored. The integration suites using the standard Rust harness reported 114 passed and 15 ignored. These counts exclude nested subprocess results.

The [Connection worker test](../src/connection_worker/linux.rs) opens `/dev/null` before applying Landlock and checks that reopening it fails with `EACCES` before installing seccomp. This ordering tests Landlock independently. Two live workers then exchange data over their own pipes while access to sibling descriptors and memory fails. The suite also exercised both Server modes, public transport, authorization service and Session broker profiles.

The [Session regressions](../tests/fs.rs) passed. The owner returned to the running PTY after transport loss. Two additional privileged runs verified that another authenticated Account could not attach and that mandatory audit blocked execution until journal recovery.

Three privileged [terminal tests](../tests/terminal.rs) passed serially with separate owner and transport accounts. They covered FUSE revocation and Session isolation, cleanup of two live mounts after service loss, and denial of interactive Account control over the authorization service.

For these tests, set `CARGO_TARGET_DIR` before building to a directory both accounts can traverse. The first run used a private home cache and failed before listening with `certificate: unexpected end of file`. Rebuilding under a dedicated directory in `/var/tmp` resolved the failure without changing home directory permissions.

## TLS signer and scope

The [Linux signer regression](../tests/tls_signer_linux.sh) passed all four combinations of ML-DSA-65 and ML-DSA-87 with combined and restartable transport. Each run checked no-new-privileges and seccomp filter mode on the signer threads, distinct process identities, denial of key access to the transport Account and an authenticated Session list. After signer shutdown, a fresh Client timed out while the Server stayed alive. Restarting the signer restored authenticated access on the same port with the original fingerprint. The test checks the Client result and does not capture UDP packets.

RJ004 covers Linux Server and supervisor profiles, restartable public transport, authorization service, TLS signer, Connection parser workers and the Session OS broker after launch. The Server retains ordinary file access under OS permissions. The broker profile is installed after starting the Account command and optional mount helper. It does not confine those children.
