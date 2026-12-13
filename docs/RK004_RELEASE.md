# Rebuilding and verifying STPT

RK004 covers the Windows x64 executable, Linux amd64 executable and Debian
amd64 package. Debug symbols, build logs and randomized signatures are outside
the byte comparison. The release key is independent of every STPT deployment.

## Two clean builds

Use two clean checkouts of the same reviewed revision with identical source
bytes, including `vendor/` and `Cargo.lock`. Keep the toolchain, SDK, package
versions and environment fixed across builds. Start with empty target
directories and no Cargo configuration or compiler flag overrides. Both
scripts use the packaging epoch 1767225600 (2026-01-01 UTC) by default. If
overriding `SOURCE_DATE_EPOCH`, record and reuse the same integer in both builds.
The Debian changelog and package timestamps use this epoch.

* On Windows x64 run `pwsh -NoProfile -File packaging/windows/build.ps1`
  with Rust 1.100.1 MSVC and Visual Studio C++ Build Tools. Collect
  `target/release/stpt.exe`. The linker uses `/Brepro`. Keep Rust and Cargo
  installation paths identical, including short names. Compiler and native
  AWS-LC diagnostics can embed them. Use neutral paths on release builders.
* On Debian amd64 run `sh packaging/debian/build.sh` with Rust 1.100.1,
  GCC, cmake, pkg-config, libfuse3-dev and debhelper. Use paths without
  whitespace. Collect `target/release/stpt` and the printed `.deb`. Rust and
  C flags remap checkout and Cargo paths. The package includes generated
  manuals and completions, so compare the whole package as well.

Record the source revision, epoch, compiler and SDK versions, builder image
digest and installed package versions with the release. A locked Cargo graph
alone does not pin native tools. To reproduce a build use its recorded
environment. Run the scripts independently in both checkouts.

## Compare and sign

Use Python 3.11+ and OpenSSL 3.5+ with ML-DSA-65 support. Stage each build
in a separate flat directory, here `a` and `b`. For version `0.7.30-0` each
must contain `stpt`, `stpt.exe` and `stpt_0.7.30+build0-1_amd64.deb`.
Use the version from Cargo.toml. The comparison checks the three SHA-256
digests and creates `a/SHA256SUMS` only on success. Stop on any error.

```sh
python packaging/release.py compare 0.7.30-0 a b
```

On an offline signing host, provision a dedicated encrypted key once in a
private directory outside the checkout and staging area. Keep the private
key there. Distribute the public key through an authenticated channel
independent of the downloads.

```sh
openssl genpkey -algorithm ML-DSA-65 -aes-256-cbc -out release-key.pem
openssl pkey -in release-key.pem -pubout -out trusted-release.pem
```

Transfer the three artifacts and manifest to the signing host. Check the
digests against both builders' results before signing. Use a trusted copy of
the script and an OpenSSL executable on a trusted PATH. Run from outside
the artifact directory.

```sh
python packaging/release.py sign 0.7.30-0 a release-key.pem
python packaging/release.py verify 0.7.30-0 a trusted-release.pem
```

Publish only the three artifacts, `SHA256SUMS` and `SHA256SUMS.sig` after
successful verification. Preserve the manifest bytes (ASCII with LF).
Recipients run the same verify command with their independently trusted
public key and expected version. The verifier regenerates the canonical
manifest and checks its detached signature. It ignores unrelated files.
The signature authenticates the set as a whole. It does not establish
which release is newest. Test with `python -B packaging/test_release.py`.

## RK004 validation, 2026-12-13

Two fresh target directories in separate source trees per platform produced
the following matching SHA-256 values for the 0.7.30-0 working tree.

```text
a29d2e4c361557db591d530cfbec3ac5f30e02a7f4ce5999cd1b221d05ee364c  stpt
122dec1a65ad2e34f45d435b20643d863cb69dae85aa469d5ba2e88f613b476a  stpt.exe
7839aa9b31cabea56487bc647bc90ee6671dd5291f5734664cf53cb1cf7be193  stpt_0.7.30+build0-1_amd64.deb
```

Both runs used Rust 1.100.1 and the default epoch. Windows builds shared
one MSVC host. Linux builds shared a Debian 12 container based on
`rust:1.100.1-slim-bookworm` at
`sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc`.
This checks repeatability within each environment. Cross-host reproduction
remains untested. OpenSSL 4.1.1 signed and verified the manifest with a
temporary ML-DSA-65 key. These are test results only.
