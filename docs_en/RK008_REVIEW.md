# RK008 independent primitive checks

[PK006 §60](https://github.com/berbunda/stpt-protocol/blob/main/specs_en/DECISIONS.md#60-liboqs-evaluation-pk006) defines the acceptance criteria. The [standalone Go executable](../tools/rk008/main.go) calls static liboqs through cgo and the Go standard library directly. It accepts only the pinned public fixtures. Fresh keys live for one process. No Cargo dependency, production key, TLS provider change or network access is needed for the test.

## Results on 2026-12-13

STPT 0.7.33-0, amd64, Go 1.27.4 and [liboqs 0.17.0](https://github.com/open-quantum-safe/liboqs/tree/0.17.0). Both runs passed the following cases per platform.

| Case | Windows 11, MinGW GCC 13.1 | Debian 12 Docker, GCC 12.2 |
| --- | --- | --- |
| ML-KEM-768 | 25 keyGen, 25 encapsulation, 25 exchanges | same |
| ML-KEM-1024 | 25 keyGen, 25 encapsulation, 25 exchanges | same |
| ML-DSA-44, -65, -87, each | 3 valid and 12 invalid, both signers | same |
| PK002 method 4 | proof accepted, wrong exporter rejected by both | same |

The Windows build enabled the portable implementations. Debian enabled portable and x86-64 implementations with CPU dispatch. The exact dispatched path was not instrumented. The Go peer uses Go's own `crypto/internal/fips140/mlkem` and `mldsa` arithmetic and operations. Source inspection found no liboqs or PQ Code Package binding in those paths. SHA-256 matched across the two Go distributions for `mlkem768.go`, `mlkem1024.go` and `mldsa.go`. The liboqs side uses mlkem-native and mldsa-native. AWS-LC shares that ancestry and is excluded from the independent count.

* For each keyGen seed, both libraries reproduce the public key and liboqs also reproduces the expanded secret key. The ACVP encapsulation group supplies unrelated public keys. Only liboqs replays those deterministic ciphertexts and secrets. For independent verification, replay each 32-byte input on the shared seed-derived key and compare both decapsulations. A bit flip yields matching fallback secrets distinct from the original. The adapter rejects truncation before C and Go rejects it directly. The reverse exchange uses fresh Go randomness.
* Both verifiers check external pure sigVer cases with the supplied contexts. Fresh signatures from each implementation use empty context. Both reject one-bit changes to the message and signature separately.
* PK002 checks exact DER structure, reconstructs the fixed signed CBOR with the full SPKI and passes the raw key to each verifier. On Windows a substituted JSON file failed the snapshot digest check. All six Rust `protocol_vectors` tests passed there, including comparison against the sibling specification checkout.

These checks cover 145 ACVP cases per platform plus local exchanges and mutations. They do not certify a module or test hybrid TLS handshakes, side channels or candidate algorithms.

## Reproduce

Use a fresh build directory. The following preparation runs from the program repository in Bash with curl, sha256sum, tar, CMake, Ninja, GCC and Go with cgo enabled. On Windows use Git Bash with MinGW GCC on PATH. Only the download step needs a network. Keep the three [NIST ACVP files](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files) byte exact. The executable checks their SHA-256 values and the LF-normalized PK002 digest before use.

```bash
set -eu
mkdir -p target/rk008
cd target/rk008
rev=c719d09ba78c58c8a2083f0967c23fafb2e088bc
base=https://raw.githubusercontent.com/usnistgov/ACVP-Server/$rev/gen-val/json-files
for op in ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203 ML-DSA-sigVer-FIPS204; do
    curl -fsSL "$base/$op/internalProjection.json" -o "${op%-FIPS*}.json"
done
curl -fsSL https://codeload.github.com/open-quantum-safe/liboqs/tar.gz/refs/tags/0.17.0 -o oqs.tar.gz
echo '1f80061524a1db057e18197492cb5dc7aeea6210d24050fb314e2c94c22e11e7  oqs.tar.gz' | sha256sum -c -
tar xzf oqs.tar.gz
```

Build and run offline in the same directory. Rebuild the Go executable with a fresh Go cache after changing the static library.

```bash
cmake -G Ninja -S liboqs-0.17.0 -B build \
  -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON \
  -DCMAKE_BUILD_TYPE=Release \
  "-DOQS_MINIMAL_BUILD=KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87"
cmake --build build
root=$(pwd -W 2>/dev/null || pwd)
export CGO_ENABLED=1
export CGO_CFLAGS="-I$root/build/include"
export CGO_LDFLAGS="-L$root/build/lib -loqs"
go run ../../tools/rk008/main.go . ../../tests/data/pk002.json
```

Any missing algorithm, digest mismatch or failed assertion exits nonzero. Review the upstream source and operation groups before updating any pin.
