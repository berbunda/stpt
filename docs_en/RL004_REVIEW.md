# RL004 · Installation, upgrade and rollback

**A4 PASS · 2026-12-20 · Codex.** Client and Server on Debian 13.8 amd64 and Windows 11 amd64 (10.0.26300). Each platform ran 0.7.33-16 → 0.7.33-18 → 0.7.33-16 → 0.7.33-18 on loopback. Baseline used direct transport and Enhanced used restartable transport. Both systems also started the candidate with restartable Baseline. These are draft builds. [A4](https://github.com/berbunda/stpt-protocol/blob/main/docs_en/RELEASE_CRITERIA.md) covers this upgrade path. Cross-platform interoperability, boot after a machine restart and release signing were outside this run.

## Installation and recovery

- Debian used [build.sh](../packaging/debian/build.sh), Rust 1.100.1, debhelper 13.24.2 and systemd 257.13. The VM already had a disabled, inactive 0.7.29+build0-1. A separate filesystem root and dpkg database isolated package operations. The VM's systemd ran the packaged unit under a temporary name with RootDirectory and MountAPIVFS. This exercised the [smoke checks](../packaging/debian/smoke.sh) with adapted paths. The original executable, unit and configuration hashes and package and service status matched after cleanup.
- The package installed disabled with no Server identity. Manuals, completions, unit validation, permissions, first start on 127.0.0.1:843 and key stability across restart passed. Killing the test Server triggered automatic recovery on the same port with a new PID. Removing the package preserved configuration, key and grants. Purging removed the packaged configuration and left the generated key and Account files.
- Windows used [build.ps1](../packaging/windows/build.ps1), Rust 1.100.1 MSVC and the [SCM installer](../packaging/windows/service.ps1). The [clean installation test](../tests/service_windows.ps1) ran with a dedicated non-administrator account. Automatic startup was configured, the initial state was stopped, and exec, ConPTY, restart, stop and unregister passed. After process loss we explicitly started the service again. Automatic startup alone does not configure crash recovery. Cleanup left no test service, account, process or installation directory. Windows retained four loaded test profiles, including one from a repeat after fixing the test's count of address rows.
- Both platforms rejected malformed Server configuration before serving. Restoring the verified configuration restored access. A live named Session remained visible after detach and disappeared across the full service stop for upgrade. Clients authenticated again. A transport-only restart has different semantics, covered in [RL003](RL003_REVIEW.md).

## Compatibility and operator procedure

1. Keep independent administrator access. Save the verified prior package or executable and protect backups of the Server and Client configuration, identities, authorized keys, trust store, permissions and service settings. Drain active work before stopping the Server. Sessions, associated history access and Server-side upload resume state end with that instance. The run checked Session disposition directly. History and upload limits follow the documented lifecycle.
2. Stop the service and install the selected package or replace the Windows executable at the registered path. Preserve the reviewed local configuration and owner/ACLs. Start the service. In both directions hashes of both configurations, the Server key, two Client keys, grants and the unchanged pin store matched. The owner could execute an identity check. The observer could list Sessions and received CHANNEL_REJECTED on exec. Invalid grants and damaged trust data failed closed.
3. Check `stpt trust list` and reconnect without a fingerprint override. This draft uses UDP 843. Use explicit public host and port in saved targets. For a port change, update listener, firewall, NAT and client targets together. The same key on a new port required independent enrollment. The original entry survived. No external firewall or NAT settings were changed.
4. A changed identity at the same address failed even with the new fingerprint supplied on login. A wrong migration fingerprint preserved the store. After independent verification, `stpt trust migrate HOST:PORT --fingerprint SHA256:...` succeeded. For rollback, stop the service, restore the approved earlier binary and compatible policy, then start and recheck permissions and trust. The old binary refused the prior Server identity while the replacement was pinned. An explicit reverse migration to a separately verified, still-authorized key restored access. Never restore revoked keys, obsolete grants or an old trust database merely to make a rollback work.

## Evidence

Local unsigned release builds used the frozen Git archives and offline locked dependencies. The local manifest covers logs, test drivers and binaries. The Debian scripts record commands specific to the isolated root. The Windows scripts extend the clean SCM test. Do not run these fixtures against a live installation.

```text
0.7.33-16  c66bd4d37825f2be184ac6ff8dc05ba25a50bb3a
0.7.33-18  a5ed4ae30e3ea763426261525f21566648c02a1f

SHA-256
58dfdacea8ec2c3b0f8284e44391abdebbf6e30b51ae60262b91147266f8ab43  stpt_0.7.33+build16-1_amd64.deb
c9c4934176b33ccce3880f4b0e8ddd2d048c7c152f82b3e0e8e2c9794539d159  stpt_0.7.33+build18-1_amd64.deb
7bb870c9678a2015584d1c750d2dcbf64a1e268b97c3bd3ca14e88a9f7eccfda  stpt16.exe
7382c9c910f2b497a51141a4fbcfb30a5affcdc3698c643e5355025892508c60  stpt18.exe
1cf6e2c8229c67db832f6f520cc6c578d238da9313da1df2e267d842e4bc227b  target/a4rc18/SHA256SUMS
```
