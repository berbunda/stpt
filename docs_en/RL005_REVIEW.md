# RL005 · STPT 0.7.33-19 release review

**A5 BLOCKED · 2026-12-20 · Codex.** Client and Server share the release binaries across Baseline and Enhanced. The dedicated release key and signature remain pending. Only disposable test keys were used. Nothing was published.

[RL002](RL002_REVIEW.md) found a PJ005 frame-size violation in the receive path shared by -19 and -20. Keep the -19 artifacts for reproducibility only. Repeat A5 on a frozen revision containing the -21 fix before signing a release.

## Reproduction

The first review of 0.7.33-18 found different Windows executables for LF and CRLF and user profile paths in Rust and AWS-LC diagnostics. This candidate replaces -18 for A5. The earlier [A3](RL003_REVIEW.md) and [A4](RL004_REVIEW.md) results apply to -18. Neither suite was repeated for -19. Reassess them before release.

1. Two clean builds per platform used separate checkouts of the recorded revision with the two archives below, empty targets, Rust and Cargo 1.100.1, offline locked dependencies and SOURCE_DATE_EPOCH=1767225600. The archives contain 372 files. Only line endings differed in 356. Each vendor check matched 144 files in quinn 0.11.12 and rustls 0.23.48. Follow [RK004](RK004_RELEASE.md) with version 0.7.33-19.
2. On the Windows 11 amd64 build host (10.0.26300, MSVC), the two executables matched byte for byte. Both contained the LF copies of the authorization and transport startup scripts. Scans found zero occurrences of the builder account name in UTF-8 and UTF-16LE. The path check rejected -18 and the build refused a profile cache. Rust paths are remapped. Native AWS-LC paths still depend on the fixed neutral Cargo cache and its short names.
3. On the Debian 13.8 amd64 VM (GCC 14.2.0, debhelper 13.24.2), the executables and packages also matched byte for byte. The Windows 11 VM separately verified the manifest and executable hashes and ran `--version` and `sessions --help`.
4. The result covers repeatability within each build environment. Builder image digests and independent cross-host builds are unavailable. The archives are alternatives for reproduction. Neither is included in the signed file list.

## Integrity checks

Windows (OpenSSL 4.1.1) and Debian (3.5.10) independently generated the same manifest. Each passed 22 checks with disposable ML-DSA-65 keys. Original and restored copies verified. Each one-byte substitution failed verification and blocked signing against stale checksums. Replacing the digest too invalidated the signature. A different key, missing or altered signature, CRLF manifest, wrong package version and empty or missing executable were rejected. The version check relies on the package filename.

## Release notes

Draft QUIC over UDP 843. Use explicit endpoints. Sessions, exec and file transfer are available. FUSE mounts require Linux. Windows additional Session accounts require S4U provisioning. File operations there use the transport account. For upgrades (procedure tested on -16 to -18), drain Sessions, back up configuration, identities, permissions, grants and pins, stop the service, replace the binary or package and restart. Full stops lose live Sessions and Server resume state. Check access and pins after restart. Follow [A4](RL004_REVIEW.md) for identity changes and rollback. Never restore revoked trust.

## Evidence

Local records are in `target/a5rc19/`. To close A5, independently authenticate the public key, verify the release signature against these exact bytes, record the result and publish approved materials through the release process.

```text
0.7.33-19  18a2a7496213184636cc5b8a183988af92899741
Git tree   7991bae61970dedc7ff6c0f64ae99bcad586d815
SHA-256
4f2f1afffd67011232720764a2174afc38f291002eb27aa894149d9d8193c886  source19-a.tgz
e7c5895caa8827c81f2bbf926b0fd918caaeee7c12804461993c83d1ba2e8a97  source19-b.tgz
4962028a5c838f553724853f1c2a60853bb51b8b9decb16bb80d9388eaafa02a  packaging/release.py
f7dd47dd26c6e8aab7878afb14fa76685bd7873681a9c2fc608b3bb62dbb5b97  SHA256SUMS
26b6feb77e980bbcc9ed1be6f1cdead8cfccd8ac01cc0d222bd641255fdba98d  stpt
948209321a94818f7f7d60f835c0b862de633646a5a5202924454b51e706a35d  stpt.exe
d1ac3ab2daf6444bdb8c24aa3020a5ac16a7d1498a9b7066e766f4c6e82946b0  stpt_0.7.33+build19-1_amd64.deb
```
