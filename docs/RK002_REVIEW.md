# RK002 Windows Client verification

On 2026-12-13, the Windows x64 release build of STPT 0.7.29-0 ran on Windows 11 build 26300.10251 against Debian 13 amd64 running the RK001 binary. Only `stpt.exe` was copied to the Windows test directory. Cargo, rustc and cl were absent from PATH. This checks execution on that Windows image, without establishing which runtime components other images include.

## Repeat the test

1. Run `cargo build --release --locked` on Windows x64. Copy `target\release\stpt.exe` to an empty directory on the test VM. Compare both copies with `Get-FileHash` and check `.\stpt.exe --version`.
2. Use a temporary Client profile. Run `.\stpt.exe keygen -i testkey` and install only its public line on the test Server. Use a root-owned authorized keys directory (0755) and Account file (0644). Obtain the Server fingerprint independently.
3. Run the following in PowerShell with the test Account, address and fingerprint substituted. Check that the remote login name matches.

```powershell
$peer = @('alice@host', '-i', 'testkey', '--fingerprint', 'SHA256:...')
.\stpt.exe sessions @peer
.\stpt.exe exec @peer whoami
.\stpt.exe connect @peer --name rk002
```

4. In the remote shell run `RKTEST=kept; echo $$; tty`. At a fresh prompt type `~.`. Confirm that `sessions` shows a running Session without Attachments. Run `.\stpt.exe connect @peer --attach rk002`, then `echo "$RKTEST $$"; tty`. Expect `kept`, the same PID and a PTY. Run `exit` and confirm the Session disappears.
5. Push a random 1 MiB file and pull it to another name. Use an unused remote path. Compare SHA-256 on all three files and compare the two Windows files byte for byte. Remove test files, credentials and temporary authorization after the run.

```powershell
.\stpt.exe fs push @peer original.bin /tmp/rk002-example
.\stpt.exe fs pull @peer /tmp/rk002-example returned.bin
Get-FileHash original.bin, returned.bin
.\stpt.exe fs remove @peer /tmp/rk002-example
```

## Observations

The executable hashes matched. Authentication, shell persistence and both transfers passed. A first authorization attempt with group-writable policy files was rejected. With a Windows OpenSSH command channel keeping stdin open, `exec whoami` waited for EOF. With stdin redirected from NUL it completed. A direct PowerShell process launch with an open redirected input pipe returned the correct login and exit code 0 within six seconds. Automatic recovery after network loss was outside this manual detach/attach test.
