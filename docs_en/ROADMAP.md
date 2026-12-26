[Русская версия](../docs_ru/ROADMAP-RU.md) · [Protocol roadmap](https://berbunda.github.io/stpt-protocol/docs_en/ROADMAP/)

This roadmap includes work on unreleased builds. The RL criteria link to the release requirements. Some test reports and implementation changes are pending publication.

This document answers for questions:"In which order is the STPT program implemented?"
Realisation track (R) of the roadmap (RULES.md §1.4). The protocol track (P) is in `stpt-protocol/docs_en/ROADMAP.md`.
`← Pxxxx` names the protocol items an item depends on; it starts only once they are at least draft.
IDs A001–D008 were renamed to RA001–RD008 on 2026-10-11 (prefix scheme change); the bare IDs are retired.

STPT 1.0 targets Windows 11 amd64 and conventional Debian-based Linux amd64 with systemd. BSD, other Linux distributions and other init systems are deferred until after 1.0.

# 1	Tier RA — Foundation / Local Prototype
- [x] RA001  <a name="RA001"></a>Project bootstrap: repositories, Rust project, licenses, docs, build check ✅ 2026-10-10
- [x] RA002  <a name="RA002"></a>CLI skeleton ✅ 2026-10-13
- [x] RA003  <a name="RA003"></a>unified client/server binary ✅ 2026-10-14
- [x] RA004  <a name="RA004"></a>configuration subsystem ✅ 2026-10-14
- [x] RA005  <a name="RA005"></a>logging/error subsystem ✅ 2026-10-14
- [x] RA006  <a name="RA006"></a>local client ↔ server communication prototype ❌ 2026-10-14

# 2	Tier RB — Transport
- [x] RB001  <a name="RB001"></a>QUIC transport ← PB001 ✅ 2026-10-17
- [x] RB002  <a name="RB002"></a>TLS 1.3 ← PB001 ✅ 2026-10-17
- [x] RB003  <a name="RB003"></a>server identity ← PB005 ✅ 2026-10-17
- [x] RB004  <a name="RB004"></a>client ↔ server handshake ← PB006 ✅ 2026-10-17
- [x] RB005  <a name="RB005"></a>STPT protocol negotiation ← PB007 ✅ 2026-10-17
- [x] RB006  <a name="RB006"></a>authentication ← PB008 ✅ 2026-10-17
- [x] RB007  <a name="RB007"></a>control stream ← PB003, PB004 ✅ 2026-10-17
- [x] RB009  <a name="RB009"></a>enforce X25519MLKEM768 on both endpoints ← PB011 ➕ 2026-12-12 ✅ 2026-12-12
- [x] RB010  <a name="RB010"></a>suppress public UDP responses until hybrid TLS admission ← PB012 ➕ 2026-12-12 ✅ 2026-12-12
- [x] RB011  <a name="RB011"></a>enforce profile-specific hybrid groups, traffic suites and silent rejection ← PB011, PB012, PB013 ➕ 2026-12-12 ✅ 2026-12-12

# 3	Tier RC — Terminal MVP
- [x] RC001  <a name="RC001"></a>Linux PTY ✅ 2026-10-18
- [x] RC002  <a name="RC002"></a>shell spawning ✅ 2026-10-18
- [x] RC003  <a name="RC003"></a>terminal I/O ← PC001, PC003 ✅ 2026-10-18
- [x] RC004  <a name="RC004"></a>terminal resize ← PC004 ✅ 2026-10-18
- [x] RC005  <a name="RC005"></a>signals / Ctrl+C ← PC005 ✅ 2026-10-18
- [x] RC006  <a name="RC006"></a>interactive applications ← PC002 ✅ 2026-10-18
- [x] RC007  <a name="RC007"></a>graceful disconnect ← PC006 ✅ 2026-10-18
- [x] RC008  <a name="RC008"></a>Windows PTY (ConPTY), Server mode on Windows ➕ 2026-10-17 ✅ 2026-11-22

# 4	Tier RD — Session Model
- [x] RD001  <a name="RD001"></a>Session ID ← PD001 ✅ 2026-10-18
- [x] RD002  <a name="RD002"></a>detached sessions ← PD002 ✅ 2026-10-18
- [x] RD003  <a name="RD003"></a>session persistence after disconnect ← PD002 ✅ 2026-10-18
- [x] RD004  <a name="RD004"></a>session list ← PD004 ✅ 2026-10-18
- [x] RD005  <a name="RD005"></a>session attach ← PD003 ✅ 2026-10-18
- [x] RD006  <a name="RD006"></a>session terminate ← PD002 ✅ 2026-10-18
- [x] RD007  <a name="RD007"></a>automatic reattach ← PD005 ✅ 2026-11-03
- [x] RD008  <a name="RD008"></a>QUIC connection migration ← PD005 ✅ 2026-11-03
- [x] RD009  <a name="RD009"></a>detach timeout in Client config; help, man and README explain that closing the window detaches ← PD002 ➕ 2026-10-13 ✅ 2026-11-03
- [x] RD010  <a name="RD010"></a>detach from another window: all Attachments or one by ID ← PD003 ➕ 2026-10-13 ✅ 2026-10-18

# 5	Tier RE — File Transfer
- [x] RE001  <a name="RE001"></a>file transfer Channel ← PE001 ➕ 2026-10-13 ✅ 2026-11-21
- [x] RE002  <a name="RE002"></a>`stpt fs`: transfer and file management ← PE002, PE003 ➕ 2026-10-13 ✅ 2026-11-21
- [x] RE003  <a name="RE003"></a>resume of transfers ← PE004 ➕ 2026-10-13 ✅ 2026-11-22
- [x] RE004  <a name="RE004"></a>metadata and Windows paths ← PE005 ➕ 2026-10-13 ✅ 2026-11-22 (Windows native file service completed in 0.4.1-0; G3 resolved)

Tier RE scenario review completed ✅ 2026-11-22, program 0.4.1-2: [results and limits](../docs/RE_REVIEW.md).

# 6	Tier RF — Client-side File Access
- [x] RF001  <a name="RF001"></a>permission grants on the Client ← PF001 ➕ 2026-10-13 ✅ 2026-11-24
- [x] RF002  <a name="RF002"></a>`stpt` command inside a Session ← PF002 ➕ 2026-10-13 ✅ 2026-11-24
- [x] RF003  <a name="RF003"></a>Server-opened Channel, confirmation dialog ← PF003 ➕ 2026-10-13 ✅ 2026-11-24
- [x] RF004  <a name="RF004"></a>directory mount on Linux (FUSE) ← PF004 ➕ 2026-10-13 ✅ 2026-11-24
- [x] RF005  <a name="RF005"></a>Migrate the Linux mount backend to `fuser` 0.19.0, remove the obsolete `abi-7-31` feature and port the mount and `Filesystem` APIs. Verify read-only access and revocation of pending reads and open descriptors on native Linux FUSE. ← PF004 ➕ 2026-11-25 ✅ 2026-11-25

Tier RF scenario review ✅ 2026-11-24, program 0.4.5-1. [Results, fixes and coverage](../docs/RF_REVIEW.md).

# 7	Tier RG — Port Forwarding
- [x] RG001  <a name="RG001"></a>local forwarding ← PG001 ➕ 2026-10-13 ✅ 2026-11-25
- [x] RG002  <a name="RG002"></a>remote forwarding ← PG002 ➕ 2026-10-13 ✅ 2026-11-25
- [x] RG003  <a name="RG003"></a>dynamic forwarding (SOCKS) ← PG003 ➕ 2026-10-13 ✅ 2026-11-25
- [x] RG004  <a name="RG004"></a>Server forwarding policy ← PG004 ➕ 2026-10-13 ✅ 2026-11-25

Tier RG full scenario review completed ✅ 2026-11-25, program 0.5.0-1. [Evidence and coverage limits](../docs/RG_REVIEW.md).

# 8	Tier RH — Audit
- [x] RH001  <a name="RH001"></a>Server audit log ← PH001, PH004 ➕ 2026-10-13 ✅ 2026-11-27
- [x] RH002  <a name="RH002"></a>terminal I/O recording ← PH002 ➕ 2026-10-13 ✅ 2026-11-28
- [x] RH003  <a name="RH003"></a>`stpt history` ← PH003 ➕ 2026-10-13 ✅ 2026-11-28

Tier RH acceptance scenarios, platform evidence and coverage limits are in [RH_REVIEW.md](../docs/RH_REVIEW.md).

# 9	Tier RI — Authentication / Identity
- [x] RI001  <a name="RI001"></a>`stpt keygen`, user key storage ← PB008 ➕ 2026-10-13 ✅ 2026-11-28
- [x] RI002  <a name="RI002"></a>authorized keys and labels ← PI001 ➕ 2026-10-13 ✅ 2026-11-28
- [x] RI003  <a name="RI003"></a>per-key restrictions ← PI002 ➕ 2026-10-13 ✅ 2026-11-28
- [x] RI004  <a name="RI004"></a>Server key rotation ← PI003 ➕ 2026-10-13 ✅ 2026-11-29
- [x] RI005  <a name="RI005"></a>hardware keys ← PI004 ➕ 2026-10-13 ✅ 2026-11-29
- [x] RI006  <a name="RI006"></a>post-quantum keys ← PI005 ➕ 2026-10-13 ✅ 2026-11-29
- [x] RI007  <a name="RI007"></a>certificates and CA ← PI006 ➕ 2026-10-13 ✅ 2026-11-29
- [x] RI009  <a name="RI009"></a>enforce ML-DSA Server identities and migrate pins, signing and rotation ← PI008, PB013 ➕ 2026-12-12 ✅ 2026-12-12
- [x] RI010  <a name="RI010"></a>migrate user keys, access grants, Session identities and credentials to ML-DSA ← PI009 ➕ 2026-12-12 ✅ 2026-12-12
  - 0.7.7-0 adds live user CA/CRL and grant reload plus offline `stpt cert check`.

# 10	Tier RJ — Hardening
- [x] RJ001  <a name="RJ001"></a>Server privilege separation ← PJ001 ➕ 2026-10-13 ✅ 2026-12-05 ([native acceptance and scope](../docs/RJ001_DESIGN.md#acceptance-for-0724-1))
  - 0.7.24-0 binds the Windows listener in the supervisor and contains each restartable transport in a kill-on-close Job.
  - 0.7.24-1 completes Linux FUSE worker cleanup on broker loss.
- [x] RJ002  <a name="RJ002"></a>fuzzing of CBOR and protocol parsing ➕ 2026-10-13 ✅ 2026-12-06 ([39 message types and verification results](../docs/ARCHITECTURE.md#rj002-message-parsing-inventory))
- [x] RJ003  <a name="RJ003"></a>Client escape-sequence protection ← PJ003 ➕ 2026-10-13 ✅ 2026-12-09
  - Completed in 0.7.24-51 on Windows and Ubuntu. [Interactive results, replay and resume regressions, and live emulator checks](../docs/RJ003_REVIEW.md).
- [x] RJ004  <a name="RJ004"></a>sandboxing (seccomp, landlock) ➕ 2026-10-13 ✅ 2026-12-12
  - Linux restartable public transport confined in 0.7.24-52. Linux authorization service confined in 0.7.24-53. Linux TLS signer confined in 0.7.24-54. Linux Session OS broker confined after command launch in 0.7.24-55. Linux Server / supervisor confined in both transport modes in 0.7.24-56. Linux Connection parser workers add Landlock to their seccomp profile in 0.7.28-1. [Linux regression results](../docs/RJ004_REVIEW.md)
- [x] RJ005  <a name="RJ005"></a>keystroke timing obfuscation ← PJ005 ➕ 2026-10-13 ✅ 2026-12-12 ([0.7.29-0 measurements and checks](../docs/RJ005_REVIEW.md))
- [x] RJ006  <a name="RJ006"></a>dependency audit ➕ 2026-10-13 ✅ 2026-11-29 ([0.7.7-2 results](../docs/RJ006_REVIEW.md))
  - Run `cargo deny --locked check` with the repository's [deny.toml](../deny.toml) against the current lockfile for Windows and Linux. Record findings and the rationale for any exceptions. See the [earlier dependency review](../docs/DENY_REVIEW_1.md).
- [x] RJ007  <a name="RJ007"></a>mutation testing with `cargo mutants` ➕ 2026-11-29 ✅ 2026-11-29 ([RI006–RI007 results](../docs/RJ007_REVIEW.md))
  - Start with Server identity verification and Account authorization (RI006–RI007). Record the revision, scope and surviving mutations. Add regression tests for observable behavior that the suite missed and rerun the affected mutations.

# 11	Tier RK — Packaging / Deployment
- [x] RK001  <a name="RK001"></a>Debian package, systemd unit ➕ 2026-10-13 ✅ 2026-12-13
- [x] RK002  <a name="RK002"></a>Windows build (Client) ➕ 2026-10-13 ✅ 2026-12-13
- [x] RK003  <a name="RK003"></a>man pages, shell completion ➕ 2026-10-13 ✅ 2026-12-13
- [x] RK004  <a name="RK004"></a>reproducible builds, release signing ➕ 2026-10-13 ✅ 2026-12-13
- [x] RK005  <a name="RK005"></a>test vector verification ← PK002 ➕ 2026-10-13 ✅ 2026-12-13
- [x] RK006  <a name="RK006"></a>Windows Server mode (ConPTY) ❌ 2026-10-17
- [x] RK007  <a name="RK007"></a>Windows Server as a service ➕ 2026-10-17 ✅ 2026-12-13
- [x] RK008  <a name="RK008"></a>prototype a liboqs test harness and cross-check KEM and signature vectors against independent implementations ← PK006 ➕ 2026-12-12 ✅ 2026-12-13

# 12	Tier RL — Release Preparation

Apply the [program release criteria](https://github.com/berbunda/stpt-protocol/blob/main/docs_en/RELEASE_CRITERIA.md) to the same candidate throughout. Repeat affected checks after changes.

- [ ] RL001  <a name="RL001"></a>align the release candidate, defaults, help, configuration and packaging with the approved wire version ([A1](https://berbunda.github.io/stpt-protocol/docs_en/RELEASE_CRITERIA/#A1)) ← PL004, PL005, PL008 ➕ 2026-12-14
- [ ] RL002  <a name="RL002"></a>verify both roles, profiles, gates and conformance across all four Windows 11 and Debian-based Linux Client/Server pairs ([A2](https://berbunda.github.io/stpt-protocol/docs_en/RELEASE_CRITERIA/#A2)) ← PK003, PL006 ➕ 2026-12-14
- [x] RL003  <a name="RL003"></a>run failure, security and resource recovery regressions and resolve findings ([A3](https://berbunda.github.io/stpt-protocol/docs_en/RELEASE_CRITERIA/#A3)) ← PL007 ➕ 2026-12-14 ✅ 2026-12-19
  - Verify global and per-source pre-authentication bounds, signer saturation and recovery in both transport modes ([PL007 finding](https://github.com/berbunda/stpt-protocol/blob/main/docs_en/PL007_REVIEW.md)).
- [x] RL004  <a name="RL004"></a>verify installation, draft upgrade, trust and state migration, service recovery and rollback on both platforms ([A4](https://berbunda.github.io/stpt-protocol/docs_en/RELEASE_CRITERIA/#A4)) ← PL004 ➕ 2026-12-14 ✅ 2026-12-20
- [ ] RL005  <a name="RL005"></a>reproduce builds, verify release signatures and tamper rejection and prepare distribution and upgrade documentation [(A5)](https://berbunda.github.io/stpt-protocol/docs_en/RELEASE_CRITERIA/#A5) ← PK004 ➕ 2026-12-14
- [ ] RL006  <a name="RL006"></a>record the A1–A5 decision and publish approved STPT 1.0.0-0 artifacts and evidence (RL001–RL005) ← PL008 ➕ 2026-12-14
- [x] RL007  <a name="RL007"></a>enforce REQUEST_RESULT error scope in the Client and parser tests. Verify close and continued use with a controlled peer on both wire versions before PL008 approval ([finding 1](https://github.com/berbunda/stpt-protocol/blob/main/docs_en/PL008_DECISION.md#finding-1--wrong-error-scope)) ← PL003, PL005 ➕ 2026-12-14 ✅ 2026-12-17 (`TESTS.md`)

- [x] RL008  <a name="RL008"></a>extend Quinn admission and ALPN regressions ← PB013, PL007 ➕ 2026-12-16 ✅ 2026-12-17
- [x] RL009  <a name="RL009"></a>verify Connection isolation on a shared UDP address ← PL007 ➕ 2026-12-16 ✅ 2026-12-19
- [x] RL010  <a name="RL010"></a>verify handshake cleanup and recovery with RL003 ← PL007 ➕ 2026-12-16 ✅ 2026-12-19
- [x] RL011  <a name="RL011"></a>derive reproducible Quinn and rustls patches from published crates ← PK004 ➕ 2026-12-16 ✅ 2026-12-19
- [x] RL012  <a name="RL012"></a>automate vendored source verification for RL005 ← PK004 ➕ 2026-12-16 ✅ 2026-12-19
- [x] RL013  <a name="RL013"></a>document patch assumptions and dependency upgrades ← PL007, PK004 ➕ 2026-12-16 ✅ 2026-12-19
- [x] RL014  <a name="RL014"></a>resolve confirmed transport patch findings from RL008–RL013 ← PL007, PK004 ➕ 2026-12-16 ✅ 2026-12-19

# 13	After 1.0

## Reserve cryptography

- [ ] RB012  <a name="RB012"></a>validate approved reserve hybrid groups with QUIC fragmentation and loss ← PB013, PB014 ➕ 2026-12-12
- [ ] RB013  <a name="RB013"></a>test FrodoKEM hybrid ClientHello delivery within the initial QUIC congestion window without Server ACKs ← PB015 ➕ 2026-12-12
- [ ] RB014  <a name="RB014"></a>verify Classic McEliece (NTS-KEM lineage) key sizes against TLS encoding limits ← PB016 ➕ 2026-12-12
- [ ] RB015  <a name="RB015"></a>test BIKE decapsulation failures and measure timing variation ← PB017 ➕ 2026-12-12
- [ ] RB016  <a name="RB016"></a>test NTRU hybrid parameter sets against independent TLS implementations ← PB018 ➕ 2026-12-12
- [ ] RI011  <a name="RI011"></a>validate approved reserve signatures and handshake limits ← PI007, PI010 ➕ 2026-12-12
- [ ] RI012  <a name="RI012"></a>measure FAEST signature sizes and authentication latency ← PI011 ➕ 2026-12-12
- [ ] RI013  <a name="RI013"></a>test MAYO credential encoding and public key size limits ← PI012 ➕ 2026-12-12
- [ ] RI014  <a name="RI014"></a>benchmark SQIsign signing and concurrent verification under load ← PI013 ➕ 2026-12-12
- [ ] RI015  <a name="RI015"></a>test FN-DSA (Falcon) signature encoding and TLS interoperability and review provider side-channel safeguards ← PI014 ➕ 2026-12-12

## Backlog — on request
Items taken up only when users ask for them.
- [ ] RG005  <a name="RG005"></a>UDP forwarding ← PG005 ➕ 2026-10-13
- [ ] RI008  <a name="RI008"></a>implement optional SLH-DSA Server Identity signatures ← PI007 ➕ 2026-11-29
- [ ] RB008  <a name="RB008"></a>implement optional HQC-KEM hybrid TLS key exchange ← PB010 ➕ 2026-11-29
