This document answers for questions:"In which order is the STPT program implemented?"
Realisation track (R) of the roadmap (RULES.md §1.4). The protocol track (P) is in `stpt-protocol/docs/ROADMAP.md`.
`← Pxxxx` names the protocol items an item depends on; it starts only once they are at least draft.
IDs A001–D008 were renamed to RA001–RD008 on 2026-10-11 (prefix scheme change); the bare IDs are retired.

# 1	Tier RA — Foundation / Local Prototype
- [x] RA001  Project bootstrap: repositories, Rust project, licenses, docs, build check ✅ 2026-10-10
- [x] RA002  CLI skeleton ✅ 2026-10-13
- [x] RA003  unified client/server binary ✅ 2026-10-14
- [x] RA004  configuration subsystem ✅ 2026-10-14
- [x] RA005  logging/error subsystem ✅ 2026-10-14
- [x] RA006  local client ↔ server communication prototype ❌ 2026-10-14

# 2	Tier RB — Transport
- [x] RB001  QUIC transport ← PB001 ✅ 2026-10-17
- [x] RB002  TLS 1.3 ← PB001 ✅ 2026-10-17
- [x] RB003  server identity ← PB005 ✅ 2026-10-17
- [x] RB004  client ↔ server handshake ← PB006 ✅ 2026-10-17
- [x] RB005  STPT protocol negotiation ← PB007 ✅ 2026-10-17
- [x] RB006  authentication ← PB008 ✅ 2026-10-17
- [x] RB007  control stream ← PB003, PB004 ✅ 2026-10-17
- [x] RB009  enforce X25519MLKEM768 on both endpoints ← PB011 ➕ 2026-12-12 ✅ 2026-12-12
- [x] RB010  suppress public UDP responses until hybrid TLS admission ← PB012 ➕ 2026-12-12 ✅ 2026-12-12
- [x] RB011  enforce profile-specific hybrid groups, traffic suites and silent rejection ← PB011, PB012, PB013 ➕ 2026-12-12 ✅ 2026-12-12
- [ ] RB012  validate approved reserve hybrid groups with QUIC fragmentation and loss ← PB013, PB014 ➕ 2026-12-12
- [ ] RB013  test FrodoKEM hybrid ClientHello delivery within the initial QUIC congestion window without Server ACKs ← PB015 ➕ 2026-12-12
- [ ] RB014  verify Classic McEliece (NTS-KEM lineage) key sizes against TLS encoding limits ← PB016 ➕ 2026-12-12
- [ ] RB015  test BIKE decapsulation failures and measure timing variation ← PB017 ➕ 2026-12-12
- [ ] RB016  test NTRU hybrid parameter sets against independent TLS implementations ← PB018 ➕ 2026-12-12

# 3	Tier RC — Terminal MVP
- [x] RC001  Linux PTY ✅ 2026-10-18
- [x] RC002  shell spawning ✅ 2026-10-18
- [x] RC003  terminal I/O ← PC001, PC003 ✅ 2026-10-18
- [x] RC004  terminal resize ← PC004 ✅ 2026-10-18
- [x] RC005  signals / Ctrl+C ← PC005 ✅ 2026-10-18
- [x] RC006  interactive applications ← PC002 ✅ 2026-10-18
- [x] RC007  graceful disconnect ← PC006 ✅ 2026-10-18
- [x] RC008  Windows PTY (ConPTY), Server mode on Windows ➕ 2026-10-17 ✅ 2026-11-22

# 4	Tier RD — Session Model
- [x] RD001  Session ID ← PD001 ✅ 2026-10-18
- [x] RD002  detached sessions ← PD002 ✅ 2026-10-18
- [x] RD003  session persistence after disconnect ← PD002 ✅ 2026-10-18
- [x] RD004  session list ← PD004 ✅ 2026-10-18
- [x] RD005  session attach ← PD003 ✅ 2026-10-18
- [x] RD006  session terminate ← PD002 ✅ 2026-10-18
- [x] RD007  automatic reattach ← PD005 ✅ 2026-11-03
- [x] RD008  QUIC connection migration ← PD005 ✅ 2026-11-03
- [x] RD009  detach timeout in Client config; help, man and README explain that closing the window detaches ← PD002 ➕ 2026-10-13 ✅ 2026-11-03
- [x] RD010  detach from another window: all Attachments or one by ID ← PD003 ➕ 2026-10-13 ✅ 2026-10-18

# 5	Tier RE — File Transfer
- [x] RE001  file transfer Channel ← PE001 ➕ 2026-10-13 ✅ 2026-11-21
- [x] RE002  `stpt fs`: transfer and file management ← PE002, PE003 ➕ 2026-10-13 ✅ 2026-11-21
- [x] RE003  resume of transfers ← PE004 ➕ 2026-10-13 ✅ 2026-11-22
- [x] RE004  metadata and Windows paths ← PE005 ➕ 2026-10-13 ✅ 2026-11-22 (Windows native file service completed in 0.4.1-0; G3 resolved)

Tier RE scenario review completed ✅ 2026-11-22, program 0.4.1-2: [results and limits](RE_REVIEW.md).

# 6	Tier RF — Client-side File Access
- [x] RF001  permission grants on the Client ← PF001 ➕ 2026-10-13 ✅ 2026-11-24
- [x] RF002  `stpt` command inside a Session ← PF002 ➕ 2026-10-13 ✅ 2026-11-24
- [x] RF003  Server-opened Channel, confirmation dialog ← PF003 ➕ 2026-10-13 ✅ 2026-11-24
- [x] RF004  directory mount on Linux (FUSE) ← PF004 ➕ 2026-10-13 ✅ 2026-11-24
- [x] RF005  Migrate the Linux mount backend to `fuser` 0.19.0, remove the obsolete `abi-7-31` feature and port the mount and `Filesystem` APIs. Verify read-only access and revocation of pending reads and open descriptors on native Linux FUSE. ← PF004 ➕ 2026-11-25 ✅ 2026-11-25

Tier RF scenario review ✅ 2026-11-24, program 0.4.5-1. [Results, fixes and coverage](RF_REVIEW.md).

# 7	Tier RG — Port Forwarding
- [x] RG001  local forwarding ← PG001 ➕ 2026-10-13 ✅ 2026-11-25
- [x] RG002  remote forwarding ← PG002 ➕ 2026-10-13 ✅ 2026-11-25
- [x] RG003  dynamic forwarding (SOCKS) ← PG003 ➕ 2026-10-13 ✅ 2026-11-25
- [x] RG004  Server forwarding policy ← PG004 ➕ 2026-10-13 ✅ 2026-11-25

Tier RG full scenario review completed ✅ 2026-11-25, program 0.5.0-1. [Evidence and coverage limits](RG_REVIEW.md).

# 8	Tier RH — Audit
- [x] RH001  Server audit log ← PH001, PH004 ➕ 2026-10-13 ✅ 2026-11-27
- [x] RH002  terminal I/O recording ← PH002 ➕ 2026-10-13 ✅ 2026-11-28
- [x] RH003  `stpt history` ← PH003 ➕ 2026-10-13 ✅ 2026-11-28

Tier RH acceptance scenarios, platform evidence and coverage limits are in [RH_REVIEW.md](RH_REVIEW.md).

# 9	Tier RI — Authentication / Identity
- [x] RI001  `stpt keygen`, user key storage ← PB008 ➕ 2026-10-13 ✅ 2026-11-28
- [x] RI002  authorized keys and labels ← PI001 ➕ 2026-10-13 ✅ 2026-11-28
- [x] RI003  per-key restrictions ← PI002 ➕ 2026-10-13 ✅ 2026-11-28
- [x] RI004  Server key rotation ← PI003 ➕ 2026-10-13 ✅ 2026-11-29
- [x] RI005  hardware keys ← PI004 ➕ 2026-10-13 ✅ 2026-11-29
- [x] RI006  post-quantum keys ← PI005 ➕ 2026-10-13 ✅ 2026-11-29
- [x] RI007  certificates and CA ← PI006 ➕ 2026-10-13 ✅ 2026-11-29
- [x] RI009  enforce ML-DSA Server identities and migrate pins, signing and rotation ← PI008, PB013 ➕ 2026-12-12 ✅ 2026-12-12
- [x] RI010  migrate user keys, access grants, Session identities and credentials to ML-DSA ← PI009 ➕ 2026-12-12 ✅ 2026-12-12
- [ ] RI011  validate approved reserve signatures and handshake limits ← PI007, PI010 ➕ 2026-12-12
- [ ] RI012  measure FAEST signature sizes and authentication latency ← PI011 ➕ 2026-12-12
- [ ] RI013  test MAYO credential encoding and public key size limits ← PI012 ➕ 2026-12-12
- [ ] RI014  benchmark SQIsign signing and concurrent verification under load ← PI013 ➕ 2026-12-12
- [ ] RI015  test FN-DSA (Falcon) signature encoding and TLS interoperability and review provider side-channel safeguards ← PI014 ➕ 2026-12-12
  - 0.7.7-0 adds live user CA/CRL and grant reload plus offline `stpt cert check`.

# 10	Tier RJ — Hardening
- [x] RJ001  Server privilege separation ← PJ001 ➕ 2026-10-13 ✅ 2026-12-05 ([native acceptance and scope](RJ001_DESIGN.md#acceptance-for-0724-1))
  - 0.7.24-0 binds the Windows listener in the supervisor and contains each restartable transport in a kill-on-close Job.
  - 0.7.24-1 completes Linux FUSE worker cleanup on broker loss.
- [x] RJ002  fuzzing of CBOR and protocol parsing ➕ 2026-10-13 ✅ 2026-12-06 ([39 message types and verification results](ARCHITECTURE.md#rj002-message-parsing-inventory))
- [x] RJ003  Client escape-sequence protection ← PJ003 ➕ 2026-10-13 ✅ 2026-12-09
  - Completed in 0.7.24-51 on Windows and Ubuntu. [Interactive results, replay and resume regressions, and live emulator checks](RJ003_REVIEW.md).
- [x] RJ004  sandboxing (seccomp, landlock) ➕ 2026-10-13 ✅ 2026-12-12
  - Linux restartable public transport confined in 0.7.24-52. Linux authorization service confined in 0.7.24-53. Linux TLS signer confined in 0.7.24-54. Linux Session OS broker confined after command launch in 0.7.24-55. Linux Server / supervisor confined in both transport modes in 0.7.24-56. Linux Connection parser workers add Landlock to their seccomp profile in 0.7.28-1. [Linux regression results](RJ004_REVIEW.md)
- [x] RJ005  keystroke timing obfuscation ← PJ005 ➕ 2026-10-13 ✅ 2026-12-12 ([0.7.29-0 measurements and checks](RJ005_REVIEW.md))
- [x] RJ006  dependency audit ➕ 2026-10-13 ✅ 2026-11-29 ([0.7.7-2 results](RJ006_REVIEW.md))
  - Run `cargo deny --locked check` with the repository's [deny.toml](../deny.toml) against the current lockfile for Windows and Linux. Record findings and the rationale for any exceptions. See the [earlier dependency review](DENY_REVIEW_1.md).
- [x] RJ007  mutation testing with `cargo mutants` ➕ 2026-11-29 ✅ 2026-11-29 ([RI006–RI007 results](RJ007_REVIEW.md))
  - Start with Server identity verification and Account authorization (RI006–RI007). Record the revision, scope and surviving mutations. Add regression tests for observable behavior that the suite missed and rerun the affected mutations.

# 11	Tier RK — Packaging / Deployment
- [x] RK001  Debian package, systemd unit ➕ 2026-10-13 ✅ 2026-12-13
- [x] RK002  Windows build (Client) ➕ 2026-10-13 ✅ 2026-12-13
- [x] RK003  man pages, shell completion ➕ 2026-10-13 ✅ 2026-12-13
- [x] RK004  reproducible builds, release signing ➕ 2026-10-13 ✅ 2026-12-13
- [x] RK005  test vector verification ← PK002 ➕ 2026-10-13 ✅ 2026-12-13
- [x] RK006  Windows Server mode (ConPTY) ❌ 2026-10-17
- [x] RK007  Windows Server as a service ➕ 2026-10-17 ✅ 2026-12-13
- [x] RK008  prototype a liboqs test harness and cross-check KEM and signature vectors against independent implementations ← PK006 ➕ 2026-12-12 ✅ 2026-12-13

# 12	Backlog — on request
Items taken up only when users ask for them.
- [ ] RG005  UDP forwarding ← PG005 ➕ 2026-10-13
- [ ] RI008  implement optional SLH-DSA Server Identity signatures ← PI007 ➕ 2026-11-29
- [ ] RB008  implement optional HQC-KEM hybrid TLS key exchange ← PB010 ➕ 2026-11-29
