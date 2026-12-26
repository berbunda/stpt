# stpt
Secure terminal access over QUIC: a single program acting as client and server, with Sessions that survive the loss of a connection.

Status: early development. Terminals and Sessions work, and `connect` attaches again by itself after a lost connection.

На русском языке · [Архитектура](docs_ru/ARCHITECTURE-RU.md) · [Дорожная карта](docs_ru/ROADMAP-RU.md) · [Тесты](docs_ru/TESTS-RU.md)

## Verifying signed releases

For releases that include `SHA256SUMS.sig`, obtain the release public key
through an independent trusted channel. With Python 3.11+ and OpenSSL 3.5+
supporting ML-DSA-65, check all three downloads and the signed manifest
before running or installing anything. Use a trusted copy of the verifier.

```sh
python packaging/release.py verify 0.7.30-0 downloads trusted-release.pem
```

Replace the example version with the version you expect. See the
[release procedure](docs_en/RK004_RELEASE.md) for the file layout and rebuild checks.

## STPT 0.5.0-1 release binaries

This release supports local, remote and dynamic (SOCKS) TCP forwarding. The
Windows 11 x86-64 and Linux x86-64 GNU builds each provide both the Client
and the Server. The [GitHub release](https://github.com/berbunda/stpt/releases/tag/v0.5.0-1)
provides `stpt.exe` for Windows, `stpt` for Linux and `SHA256SUMS`.
Keep all three downloads together to verify them with `sha256sum -c SHA256SUMS`.
For the single-platform examples below, place the downloaded binary in the
indicated platform directory. The local distribution is under `target/dist/stpt-0.5.0-1/`.
Run the check for your platform from that directory, or from a copy with
the same layout.

**Windows (PowerShell)** — check the executable against its release digest.

```powershell
$expected = 'd85695cafec8f2b8e61a43e58021e6c751cc61dcbd79204d53d8f0256b0dbd2f'
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath .\windows-x86_64\stpt.exe -ErrorAction Stop).Hash
if ($actual -ne $expected) { throw 'STPT SHA-256 mismatch' }
'windows-x86_64/stpt.exe: OK'
```

**Linux (GNU coreutils)** — check the Linux binary against its release digest.

```sh
echo '8956249a019626c402bd2975282057a9b6aa535f5965d0435e1272c7a079a081  linux-x86_64/stpt' | sha256sum --check
```

The Linux check prints `linux-x86_64/stpt: OK` on success. If you have both
platform directories and the local distribution's `SHA256SUMS`, `sha256sum -c SHA256SUMS`
checks both binaries. After verification, run `.\windows-x86_64\stpt.exe --version`
or `./linux-x86_64/stpt --version` to confirm `stpt 0.5.0-1`. If copying the
Linux file dropped its execute bit, restore it with `chmod +x linux-x86_64/stpt`.
The [release notes](docs_en/RELEASE.md) record build provenance and validation.

## Manuals and shell completion

The Debian package installs section 1 manuals and completion scripts for Bash
(with `bash-completion`), Zsh and Fish. Try `man stpt`, `man stpt-connect` or
`man stpt-trust-list`.

With a standalone binary, run `stpt man ./man1` to create a new directory
of manuals for this build. Read a page with `man -l ./man1/stpt-connect.1`.
The parent directory must exist. An existing output directory is refused.

`stpt completions SHELL` writes a script to standard output. Use the command
for your shell and regenerate after upgrading the binary.

| Shell | Load for this session or save for the next one |
| --- | --- |
| Bash | `source <(stpt completions bash)` |
| PowerShell | `stpt completions powershell \| Out-String \| Invoke-Expression` |
| Fish | `stpt completions fish \| source` |
| Zsh | Save `stpt completions zsh > _stpt` in a directory on `$fpath` before running `compinit`. |
| Elvish | `stpt completions elvish > stpt.elv`, then `eval (slurp < stpt.elv)`. |

## Commands

```
stpt server [--listen ADDR:PORT] [--fingerprint]
stpt connect ACCOUNT@HOST:PORT [--terminal-cover] [--name NAME | --attach SESSION [--takeover] [--read-only]]
stpt exec ACCOUNT@HOST:PORT [--no-shell] COMMAND...
stpt sessions ACCOUNT@HOST:PORT
stpt detach ACCOUNT@HOST:PORT SESSION (--all | --id ATTACHMENT)
stpt terminate ACCOUNT@HOST:PORT SESSION [--force]
stpt trust list
stpt trust remove HOST:PORT
```
Every command with `ACCOUNT@HOST:PORT` also accepts `--fingerprint SHA256:...` (see Server key) and `-i PATH` (see User key).

- From 0.7.33-23, specify the UDP port on both ends. Set `--listen ADDR:PORT` or `listen` in server.toml. The command `server --fingerprint` needs no listener. Replace PORT with the actual number. For a local test with an available port, run `stpt server --listen 127.0.0.1:50843` and use `stpt connect alice@127.0.0.1:50843`. The number 50843 is an example for local testing only. Bracket IPv6 addresses, as in `alice@[2001:db8::1]:PORT`. Both transport profiles use ALPN `stpt`.
- `SESSION` is a Session ID, a unique prefix of it, or a Session name.
- `stpt server` runs the Server, every other command the Client. Server mode is available on Linux and Windows 11 (ConPTY). Windows supports additional local Accounts for interactive and pipe-based Sessions through provisioned S4U tasks. File operations use the transport Account on local volume drives (G3 resolved).
- `stpt help COMMAND` shows the options of a command.
- Messages go to standard error. `-v` shows more (`-vv`, `-vvv` even more), `-q` errors only. The Server logs to standard error, which systemd keeps in the journal.

# Terminal
`stpt connect alice@host:PORT` starts the login shell of the Account `alice` on the Server in a new Session, with a terminal. `stpt exec alice@host:PORT COMMAND...` runs a command without a terminal: its output and error output arrive separately, and `stpt` exits with the exit code of the command.

- As with ssh, the arguments of `exec` form one command line for the shell of the Account: `stpt exec alice@host:PORT 'ls *.log'` expands `*` on the Server. `--no-shell` passes each argument unchanged.
- On Unix Servers, Ctrl+C during `exec` interrupts the remote command; a command that ignores it keeps running, and pressing Ctrl+C three times ends `stpt` itself. In `connect` Ctrl+C goes to the remote shell, including Windows ConPTY. A Windows command without ConPTY has no isolated console INT equivalent and ignores that signal; use `terminate` to end its Session.
- Exit code 255: an STPT or connection error, the remote program was killed by a signal (`stpt` names it), or `stpt` was interrupted.
- Stopping the Server (`systemctl stop`, TERM, or Ctrl+C in the foreground) ends all Sessions; the Clients report `closed by the peer: SERVER_SHUTDOWN`.
- The Server starts the shell as the Account, so it must run as root (or as that Account). The environment is that of a login: `PATH` and the locale come from `/etc/environment` and `/etc/default/locale` (or `/etc/locale.conf`) on the Server. Of the Client's environment only `LANG` and `LC_*` reach the shell and replace the Server's locale; `STPT_SESSION` holds the Session ID.
- If the Client's locale is not installed on the Server, programs fall back to ASCII and warn (`locale: Cannot set LC_CTYPE`), as with ssh: install it on the Server (`sudo locale-gen ru_RU.UTF-8` on Debian) or unset `LANG` on the Client.

## Keystroke timing

Use `stpt connect alice@host:PORT --terminal-cover` for a new interactive shell or `stpt connect alice@host:PORT --attach work --terminal-cover` to return to one. Both peers must support this option. It requires a writable PTY and conflicts with `--read-only`. Automatic reconnect keeps the requirement. Specify it again for each manual attach. If negotiation fails the Client stops without opening an uncovered terminal.

Cover traffic reduces what a network observer can infer from the timing of input and echo. Both peers send fixed-size frames every 20 ms, even while idle. Budget about 13.25 kB/s per direction plus transport overhead. Terminal data is limited to 12.7 kB/s per direction. Large pastes, screen updates and replay can be slow, including for other viewers of the same Session.

QUIC packet timing and sizes can still vary. Other Attachments, controls and command effects can reveal activity. The Server and remote program still receive the input. [Measurements and limitations](docs_en/RJ005_REVIEW.md)

# Sessions
A Session keeps running when its Client goes: after `Enter ~ .` (detach, as the escape of ssh), a closed window or a lost connection. Attach to it again from any computer with a key of the same Account.

**Closing the window does not end the Session, it only detaches.** Its programs keep running and detached Sessions accumulate on the Server until you end them with `exit` or `stpt terminate`, or set `detach_timeout` (see Configuration).

```
stpt sessions alice@host:PORT                       # list the Sessions of the Account
stpt connect alice@host:PORT --name work            # a new Session named work
stpt connect alice@host:PORT --attach work          # attach to it again
stpt detach alice@host:PORT work --all              # detach all Attachments (from another window)
stpt terminate alice@host:PORT work                 # end it: HUP, KILL after 5 s (--force: at once)
```
- `SESSION` is the Session ID, its name, or a unique beginning of the ID as `stpt sessions` shows it.
- Several Clients may be attached to one Session at once; all see the output, all may type. `--read-only` only watches; `--takeover` detaches the others first. The size of the window that typed last applies.
- Attaching shows the last output of the Session first (up to 16 KiB), so a full-screen program redraws.
- A Session whose program has exited stays until a Client has seen its exit status (at most 24 hours), so `stpt connect --attach` still shows how it ended.
- In `connect`, `~.` is recognized only at the start of a line: right after Enter, or first thing after attaching. Mouse movement and other reports of the terminal in between do not matter; arrow keys, function keys and Esc do. Type `~~` for a `~` at the start of a line. With a non-English keyboard layout, switch to English for `~`.
- Stopping the Server ends all Sessions.

A change of network (Wi-Fi to mobile, a new address) is not even a lost connection: within about a second the Client moves its connection to the new address, and `connect` and `exec` go on without a message. An outage shorter than a minute just pauses them.

A lost connection in `connect` is repaired automatically: the Client notices it after 60 s of silence, says `connection lost`, logs in again with your key and continues where the output stopped.
- What you type until `attached again` appears is dropped, so a command typed blindly never runs later. `Enter ~ .` gives up; `stpt connect --attach` still continues the Session.
- If the Session produced more than the Server keeps (256 KiB) meanwhile, the Client says how many bytes were lost, and a full-screen program redraws.
- Over a full-screen program the messages appear on the last row; after attaching, the program is made to redraw by a brief size change. With `--read-only` the size cannot change: the screen stays as it is until the program redraws by itself.
- The Client stops trying after an hour (`reattach_timeout`, see Configuration), and at once if the Server key has changed, your key is refused or the Session is gone.
- `exec` does not reconnect: it reports the lost connection and exits with 255. Input is not numbered like output, so reconnecting could silently lose part of what a pipe sends to the command.

# Files
`stpt fs` transfers regular files and manages files on Linux and Windows Servers under the Account's filesystem permissions. It needs no terminal or Session. Linux Server paths are absolute POSIX paths; Windows Server paths are absolute local-volume drive paths. Local paths use the Client's native syntax. The Windows file service uses the transport Account/token; G3 is resolved in 0.4.1-0.

```
stpt fs push alice@host:PORT ./local.bin /home/alice/remote.bin
stpt fs pull alice@host:PORT /home/alice/remote.bin ./copy.bin
stpt fs stat alice@host:PORT /home/alice/remote.bin
stpt fs list alice@host:PORT /home/alice
stpt fs mkdir alice@host:PORT /home/alice/new-directory
stpt fs rename alice@host:PORT /home/alice/old-name /home/alice/new-name
stpt fs remove alice@host:PORT /home/alice/empty-directory
```

- Every operation accepts `--fingerprint` and `-i` as the terminal commands do. `stpt fs help COMMAND` describes its arguments. Success exits with 0; file or Connection errors with 255.
- Push and pull transfer one regular file. No recursive copying, wildcard expansion, implicit parent creation or automatic destination-name selection is performed. Uploads use private staging and are published atomically only after verification. An interrupted or failed upload does not expose a partial destination.
- BLAKE3 verifies transfers by default. `--hash sha256` on push or pull explicitly requests SHA-256; the Server confirms that exact algorithm. Data stays inside QUIC/TLS in both cases. Files use bounded blocks, including files larger than 4 GiB; both roles default to an 8 GiB per-file limit.
- Existing destinations are protected by default, including a destination created concurrently with the transfer. Pull `--replace` explicitly permits local replacement; rename `--replace` permits an atomic native replacement. **Push cannot replace an existing destination yet:** even with `--replace` it returns UNSUPPORTED. This preserves the protocol's regular-file-only replacement requirement without a check/rename race. There is no delete-and-retry fallback.
- `list` prints kind, logical size (or `-`) and a byte-escaped entry name, separated by tabs; `stat` prints kind and size. A failed listing may already have printed incomplete batches. Neither transfers nor listings are filesystem snapshots. Add `--metadata` to stat/list to append mtime, POSIX rwx mode and Windows read-only columns. Timestamps, permissions and source ACLs are informational and are not copied.
- Final symlinks are inspected, removed or renamed as entries. This implementation refuses downloads through final symlinks; Linux directory listing may follow one. Windows refuses traversal through every reparse point, including junctions and a final directory link. Devices, FIFOs and sockets are not transferred. The service is not confined to the home directory: normal Account permissions apply.
- Download publication keeps the verified staging object pinned: Unix uses a private directory and descriptor-relative publication; Windows uses a protected file and native file/directory handles. Swapping a temporary name cannot substitute unverified bytes.
- Ctrl+C cancels the operation. A Connection loss or missing final result is an error; a modifying operation may already have committed. STPT does not automatically retry it. Explicit resume and path/metadata rules are described below. File Channels and terminal Sessions can run concurrently on either primary platform.

## Paths and metadata
The remote path chooses its own kind independently of the Client OS. `/home/alice/a` uses POSIX byte components; a Windows drive path such as `'C:\Data\a'` or `'c:/Data/a'` uses Unicode text components and an uppercase drive letter. Quote paths as required by your shell. POSIX paths supplied on Unix preserve non-UTF-8 bytes and ordinary backslashes; Windows input that cannot be represented as Unicode scalar text is refused. Names are never case-folded or Unicode-normalized. An unsupported path kind returns UNSUPPORTED; Linux Servers do not reinterpret Windows paths as POSIX names.

Windows paths reject UNC, device/extended namespaces, drive-relative paths, ADS, empty components, `.`/`..`, control/reserved characters, trailing ASCII dots/spaces and reserved device names (including extensions and COM/LPT superscript variants). A drive root may be used for stat/list only. POSIX roots have the same operation restriction. Native filesystem name/length/permission checks still apply on the Server. Windows resolves actual local drive roots to volume GUIDs, refuses network and substituted drive aliases, and opens one component at a time relative to pinned directory handles. It inspects final links for stat/remove/rename without following them. Uploads use protected owner/SYSTEM/Administrators ACLs, delete-on-close staging and atomic no-replace hard-link publication. Filesystems must support the required native ACL, handle identity and hard-link operations; unsupported operations are refused. Pinned directories cannot be moved or deleted until the operation or retained upload ends. Ordinary Windows sharing conflicts can cause ACCESS_DENIED.

```
stpt fs stat alice@host:PORT /home/alice/a --metadata
stpt fs list alice@host:PORT /home/alice --metadata
```

The usual columns remain unchanged; `--metadata` appends `mtime`, `mode`, `readonly`, separated by tabs. Missing/inapplicable values are `-`. Mtime is UTC epoch `[seconds,nanoseconds]` with nine fractional digits: `[-1,500000000]` denotes half a second before 1970. POSIX mode is three octal rwx digits, with no set-ID/sticky bits; Windows read-only is `true`/`false`. Linux stat and directory listings inspect final links as entries and report their own metadata, not the target's. Stat sizes may exceed the configured transfer limit. Unknown entry kinds display as `other` without inferred attributes.

Listing names are validated for their remote path kind and escaped for terminal display. POSIX bytes keep their byte-escaped form; Windows Unicode text preserves visible characters while escaping controls and direction-formatting characters. No local path is constructed from a remote listing name: downloads always use the explicit local destination, avoiding implicit name conversion, collisions and link traversal. Metadata never grants authority or changes destination ACLs, ownership, attributes or timestamps. New uploads retain their private creation policy; rename uses native metadata semantics.

## Resume
Add `--resume-state DIRECTORY` to push or pull to opt in. After a lost Connection or file timeout, rerun the **same command** with the same directory to request resume explicitly:

```
stpt fs push alice@host:PORT ./local.bin /home/alice/remote.bin --resume-state ./upload-state
stpt fs pull alice@host:PORT /home/alice/remote.bin ./copy.bin --resume-state ./download-state
```

The directory belongs to one transfer: it binds the verified Server Identity, Account, remote path, local path, algorithm and replacement policy. Use a dedicated private directory; STPT requires mode 0700 and the current owner on Unix, and restricts its Windows DACL to the owner and SYSTEM. Existing state files must also belong to the current user and remain private. Windows creates state directories/files atomically with a private descriptor and explicit current owner, checks the opened object before writing, and refuses unsafe existing state. Concurrent use is locked. Download state must be on a filesystem that can publish to the chosen local destination using the requested native operation; choosing a directory beside that destination is recommended. Both endpoints reread and hash the prefix, then verify the whole file including that prefix. A changed download length/prefix is refused; a changed upload prefix cancels the attempt. A changed suffix is not an immutable historical snapshot.

There is no automatic retry, restart from zero or hash downgrade. `RESUME_BUSY` means the earlier upload still owns the token; retry the same command after it ends. `RESUME_UNAVAILABLE` can mean expired, evicted, mismatched, consumed or restarted Server state; it does not prove whether an upload was published. In particular, loss of the final result after FILE_END leaves an unknown outcome. Inspect the destination before deciding on a separate fresh transfer. A refused resume keeps its Client record; use another directory for a deliberate fresh attempt. A zero-byte download checkpoint cannot resume and likewise needs an explicit fresh attempt.

Server upload state is private to the running Server and expires one hour after interruption. Fixed limits reserve the full declared lengths: 4 uploads / 8 GiB per Account, 16 uploads / 16 GiB total, within the 32-worker limit. Upload retention is admitted on the first request of a new file Channel. Only detected Connection loss or a no-progress timeout before complete FILE_END qualifies; Ctrl+C, explicit cancellation, errors, complete FILE_END and graceful Server shutdown discard upload state. Retained workers keep Account-owned staging and the original directory identity; current authentication, credentials, permissions and policy are rechecked. Server restart invalidates tokens. The Server holds no download resume state.

Successful completion and explicit cancellation remove the Client record and partial data; an empty directory and its lock file remain for safe concurrent locking. Keep tokens and partial files private. To abandon saved Client state, remove the dedicated directory when no command uses it; interrupted Server uploads expire independently. Without `--resume-state`, transfers retain their previous cleanup behavior.

# Private key, public key, fingerprint
Three different texts appear around keys. Do not mix them up.

<details>
<summary>What each one looks like and where it is</summary>

**Private key** — a PEM PKCS#8 file. Secret: it never leaves its machine; never copy, send or paste it anywhere (also not into `--fingerprint`). Files: `/etc/stpt/server_key` on the Server, `id_ml_dsa` on the Client.
```
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIE…
-----END PRIVATE KEY-----
```

**User public key** — the complete Base64 DER SubjectPublicKeyInfo on one line. Give the administrator the line printed by `stpt keygen`. For an existing key with an ML-DSA capable OpenSSL build, recover the public line with
```
openssl pkey -in id_ml_dsa -pubout -outform DER | openssl base64 -A
```

**Fingerprint** — `SHA256:` and 43 characters, computed from a public key (this one from the public key above). Not secret. It is what you compare, in full, and what `--fingerprint` takes. `stpt server --fingerprint` prints the one of the Server key; `stpt trust list` and the Client messages show fingerprints too.
```
SHA256:mskzIR8pKPbyewk8I+WgXjvBQaQbFA9RwVO8MvQ0apc
```
</details>

# Connection limits

Each Server listener accepts up to 64 simultaneous attempts through authentication, including up to eight from one IP. Clients behind a shared NAT share those eight slots. Excess attempts receive no reply and may time out. Retry after other attempts complete. Authenticated Connections no longer occupy these slots.

# Keeping a terminal through a transport restart

Both Linux transport modes require seccomp and Landlock. The Server applies its profile before accepting connections. With forwarding disabled, the restartable supervisor keeps the original bound UDP socket and cannot open another Internet datagram socket. The combined Server can open datagram sockets for QUIC. Both modes permit IPv4 stream sockets for local Session file and mount requests. Account commands start through a separate Session broker launcher.

Set `restartable_transport = true` at the top level of `server.toml` before starting the Server. The default is `false`. In this mode the log entry `QUIC transport ready` identifies the public listener process by PID. On Windows the supervisor binds the configured UDP address exclusively. On Unix a listener OS broker performs the bind. The Server retains that socket and gives each replacement transport a descriptor for it. The port stays reserved even when the configured port is zero and the OS chooses the number. The owner can authenticate again and attach to the same Session ID while retention permits. The shell, PTY, and retained output stay with the running Server instance. Stopping the parent `stpt server` ends that instance and its Sessions. Linux restartable transport requires enabled Landlock ABI 3 or later and seccomp filter support on x86-64 or little-endian AArch64. Each generation must enter both sandboxes before it reports readiness.

Set the top-level `transport_account` to run the public listener under a dedicated OS identity on every launch. The Server and its Session brokers keep the launching identity. Provision the network account with read access to the Server configuration and access to its TLS identity (a local key or the configured signer). Protect the executable, configuration, policy and their parent directories against writes by the network account. Omitting `transport_account` retains the launching identity for the public transport.

- **Linux.** Set `transport_account = "stpt-net"` to a provisioned system user with a non-root primary group. The supervisor needs permission to change UID and GID and clear supplementary groups. For a privileged UDP port, give the launching service permission to bind it. The network account receives the bound socket and needs no bind capability. With local signing, provision the network user's key with mode 0600.
- **Windows 11.** Set `transport_account` to the SID of a dedicated local standard user with batch logon rights. Register a least-privilege S4U task named `\STPT-Network-<network SID>`. Its single executable action runs the installed Server image with arguments `__stpt-transport-s4u <supervisor SID> $(Arg0) "<absolute server.toml path>"`. Grant the supervisor read and execute rights on this task. Grant Session task activation rights to the broker identity. The test fixture includes the task registration and ACLs. [Windows fixture](tests/session_accounts_windows.ps1)


# TLS signing service

On Linux and Windows, provision two OS accounts and set an absolute `identity_key` path in the administrator-controlled Server configuration. Give only the signing service and trusted administrators access to the key and its parent directory. Run the transport as an unprivileged account. Add this table after the top-level settings, substituting local user SIDs for the two login names on Windows.

```toml
[tls_signer]
endpoint = "production"
signer_account = "stpt-key"
transport_account = "stpt-net"
```

Start `stpt tls-signer --config PATH` under the signing account before starting `stpt server --config PATH` under the transport account. Use `stpt tls-signer --config PATH --fingerprint` under the signing account to obtain the pin. The transport requires an OS permission denial when opening the key. On Linux the signer requires Landlock ABI 3 or later and seccomp filter support. It loads the key and enters the sandbox before accepting requests. Each new full TLS handshake needs a response from the signing service. The transport allows one active signing request and 16 queued requests. The three-second deadline includes queue time. A full queue or timeout fails the handshake. Existing configurations without this table use the transport's local identity key.

# Authenticated Connection workers

Set `authorization_account` in the Server configuration to run authorization under a separate OS account. Omitting it keeps the transport account. Changing it requires a Server restart. If the configured identity cannot start, the Server refuses to listen.

On Linux each Session OS broker enters its seccomp and Landlock sandbox after launching the verified Account command and before reporting it ready. The command keeps its normal Account permissions. When FUSE is available, a per-Session helper owns the pinned mount namespace and releases its mounts when the broker exits.

On Linux the authorization service requires seccomp filters and Landlock ABI 3 or later, including when it runs under the default identity. Its read scope includes the configuration directory, the authorized keys directory, and directories containing the initial user CA bundles. Publish replacement configuration files and bundles inside those trees. Restart the Server when provisioning a new policy directory outside them. OS permissions still apply to every file, including other files in a permitted tree. Account lookup can read the system libraries and the startup instances of `/etc/passwd`, `/etc/nsswitch.conf` and `/etc/ld.so.cache`. On GNU/Linux, replacing `/etc/passwd` no longer requires a restart for local Accounts when NSS lists `files` first without action overrides. The replacement must be a regular, root-owned, world-readable file of at most 8 MiB without group or other write access. Symlinks are refused. If the sandbox cannot open the replacement, only verified local entries can authorize a login or Session launch. For other NSS configurations, or after replacing the other startup files, restart if lookup needs the new files. Plan for loss of retained Sessions on full restart. [Regression](docs_en/RL003_REVIEW.md)

On Linux, specify the login name of a provisioned non-root user, for example `authorization_account = "stpt-auth"`. The launcher needs permission to change UID and GID and clear supplementary groups. Give the service read access to root-owned policy files and search access to their directories. Keep policy directories administrator-writable. Restrict the private Server key to the signing account when using a separate signer, or to the transport account when using local signing.

On Windows, specify the SID of a local standard user. From the transport account on the Server machine, export a PowerShell credential for `COMPUTER\local-user` with `Export-Clixml` to `authorization-<SID>.xml` beside the configuration. Protect this file with an administrator-controlled ACL. Grant the service read/execute access to the installed executable and its runtime libraries, read access to policy, and no access to the private Server key. The authorized-keys filename still names the Account served by the transport. Run the separate-account Windows test from an elevated interactive session. A child started with alternate credentials from an SSH session can fail during Windows initialization (0xC0000142). The Server then refuses startup.

The Server starts one authorization service before listening. It checks Account policy at login and decides whether the authenticated key permits a requested operation on that Connection. If the service exits, authenticated Connections close. Restart the Server to accept logins again.

On Linux and Windows, each authenticated Connection has a separate process that parses control requests and Channel openings, decodes incoming Channel frames and encodes outgoing frames. The Server admits up to 128 such workers. If it cannot start an isolated worker, the Connection closes. Linux requires procfs, `close_range(CLOSE_RANGE_CLOEXEC)`, Landlock ABI 3 or later and seccomp filter support. Activating both restrictions is required before the worker can process messages. The filter supports little-endian x86-64 and AArch64. Windows uses restricted tokens, local named pipes and Job objects. [Server architecture](docs_en/ARCHITECTURE.md)

# Windows Server
Windows 11 runs terminal Sessions through ConPTY and commands through built-in Windows PowerShell. By default the Server serves the canonical Account name returned by `[Environment]::UserName`. Commands for that Account use the transport token, including its elevation state.

## Windows service

STPT 0.7.32-0 can run under the Windows Service Control Manager (SCM).
Use a dedicated **non-administrator local user** with the **Log on as a
service** right. The default Session Account inherits this token. Only
authorize keys whose owners may act as that user. The service refuses
built-in system identities, domain accounts and active administrator tokens.

1. Install `stpt.exe` under an administrator-controlled directory. Grant
   the service user read and execute access. Keep the executable, parent
   directories, configuration and authorized key files protected from
   modification by ordinary users, including the service user.
2. Provide an absolute path to an existing Server configuration. Use
   absolute paths inside it too, since the SCM working directory can differ
   from your console. Start with `listen = "127.0.0.1:50843"`. Grant the
   service user read access to the configuration and authorized keys.
   For a local identity, generate and record the fingerprint with
   `stpt server --config C:\ProgramData\stpt\server.toml --fingerprint`
   before granting that user read access to the private key. Restrict key
   access to that account, SYSTEM and Administrators. Use Administrators
   as owner. The [VM test](tests/service_windows.ps1) shows example ACLs.
3. Run the following in elevated PowerShell from the repository root.
   Replace the paths and user name as needed. The password goes to SCM
   through the credential object. Registration leaves the service stopped.
   Omit `-Automatic` for manual startup.

```powershell
$paths = @{
    Binary = 'C:\Program Files\STPT\stpt.exe'
    Config = 'C:\ProgramData\stpt\server.toml'
}
$account = Get-Credential -UserName '.\stptsvc' -Message 'STPT service account'
.\packaging\windows\service.ps1 @paths -Credential $account -Automatic
Start-Service STPT
Get-Service STPT
```

Use `Restart-Service STPT` after configuration changes. Stopping or
restarting the service ends Sessions. To unregister it, run
`.\packaging\windows\service.ps1 @paths -Remove` before deleting the
installed files. The script preserves the account, its rights, keys and
configuration. Use `sc.exe query STPT` to inspect service-specific exit
codes. Code 1 indicates an unsuitable account, 2 a Server failure and 3
an unexpected service exit. The `service` subcommand is for SCM only.

## Additional local Accounts

For interactive shells and pipe-based commands such as `stpt exec`, provision a Task Scheduler S4U task for each additional local Account. Give the user the **Log on as a batch job** right. Install the Server binary and its runtime in a directory writable only by trusted administrators. The task runs the installed binary at limited privilege under the Session owner's SID. Use a fixed action, allow parallel instances and disable the task execution time limit so that Sessions can survive long disconnects.

Name the task `\STPT-Session-<owner SID>`. Its action arguments are `__stpt-session-s4u <transport SID> $(Arg0)`. Task Scheduler substitutes a fresh hexadecimal instance ID. Grant the transport read and execute access to the task. An administrator registers the task with logon type `TASK_LOGON_S4U` and supplies the owner's credential once. The Server configuration contains only names and SIDs. The VM fixture shows the Task Scheduler registration calls. [Windows fixture](tests/session_accounts_windows.ps1)

Put the user's public key in `authorized_keys\ACCOUNT` and add a table to the Server configuration. Replace the example with the canonical name and SID reported by `Get-LocalUser`.

```toml
[windows_session_accounts]
alice = 'S-1-5-21-111111111-222222222-333333333-1001'
```

These Accounts support Session creation, listing, management and reattachment, subject to their authorized-key rights. Interactive S4U Sessions use ConPTY under the token of the Session owner. Reconnecting resumes the running shell with its terminal state. Processes in the command Job can use the Session-local API. With history collection enabled, only the original command process can submit history for its Session. Reading history requires the configured Account policy and key right. Windows file operations and TCP forwarding remain scoped to the transport Account.


Default Server files are under `%PROGRAMDATA%\stpt`. For a foreground Server without administrator setup, choose a dedicated directory under your own `%LOCALAPPDATA%`, create its `authorized_keys` subdirectory and pass an explicit configuration file. Protect the directory, configuration and authorized keys from writes by other ordinary Accounts. For example, in PowerShell, for a new directory you own:

```powershell
$stptServerDir = Join-Path $env:LOCALAPPDATA 'stpt-server'
$stptAccount = [Environment]::UserName
New-Item -ItemType Directory -Force $stptServerDir | Out-Null
icacls $stptServerDir /inheritance:r /grant:r "${stptAccount}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
New-Item -ItemType Directory -Force (Join-Path $stptServerDir 'authorized_keys') | Out-Null
```

Put the authorized public-key line in `authorized_keys\ACCOUNT`. Create `server.toml` with your actual absolute paths (TOML single quotes preserve backslashes):

```toml
identity_key = 'C:\Users\Alice\AppData\Local\stpt-server\server_key'
authorized_keys = 'C:\Users\Alice\AppData\Local\stpt-server\authorized_keys'
listen = '127.0.0.1:50843'
```

Run `stpt server --config PATH --fingerprint`, verify the fingerprint on the Client, then start `stpt server --config PATH`. Select a reachable listen address explicitly for remote access. Private keys are created with an owner/SYSTEM/Administrators DACL; unsafe key/configuration ACLs and final reparse points are refused. Keep installation/configuration ancestor directories under trusted control as well.

Windows supports `connect`, `exec`, Sessions, detach/reattach, resize and termination. `--no-shell` transports arguments through a private single-binary helper so empty arguments, quotes and metacharacters reach a native executable unchanged. Batch files require an explicit shell command. ConPTY dimensions are limited by Win32 signed coordinates (32767 per dimension); oversized openings are refused. TERM/KILL/HUP map to owned Job termination; unsupported POSIX signals are ignored. Closing the Server, even forcibly, closes its kill-on-close Jobs and ends Session descendants. `stpt fs` is available for this same Account/token on local volume drives; file limits, explicit resume and private upload publication apply as described above. G3 is resolved. The [Tier RE scenario review](docs_en/RE_REVIEW.md) is complete in 0.4.1-2, including native Windows/Linux tests and real downloads above 4 GiB.

# Server key
Set `transport_profile` at the top level of both the Client's `config.toml` and the Server's `server.toml`. The default `"baseline"` requires X25519MLKEM768. Set `transport_profile = "enhanced"` on both endpoints for SecP384r1MLKEM1024. Restart the Server after changing the setting. Both profiles offer AES-256-GCM, ChaCha20-Poly1305 and AES-128-GCM in that order.

A missing matching hybrid share or Server signature scheme results in zero UDP replies, including for fragmented ClientHello messages. The Client can time out. The profile also applies to reattach, migration and rotation. The compatibility flag `--require-ml-dsa-65` asserts baseline and conflicts with enhanced.

### Organizational certificates

STPT supports two independent uses of an organizational CA. The Client can authenticate a Server by its X.509 certificate. The Server can accept short-lived user certificates for selected Accounts. Either can be deployed with the existing raw-key mechanism on the other side.

**Server identity.** Provision a profile-matching ML-DSA PEM PKCS#8 private key and its public PEM certificate chain. Put the leaf first, followed by intermediates in issuer order. Omit the trust anchor. The leaf needs digitalSignature key usage, serverAuth extended key usage and a DNS or IP subjectAltName matching the address the user actually enters.

```toml
# server.toml
identity_key = "/etc/stpt/server.key"
certificate_chain = "/etc/stpt/server-chain.pem"
```

On each Client, bind the address and port to a local PEM bundle containing exactly one trusted CA certificate and a current, complete CRL from every issuer on the chain. Provide a signed empty CRL when the issuer has revoked no certificates. Install these files in administrator- or user-controlled directories. The Server and Client check the bundle's file permissions. On Unix the CA bundle and TOML files enabling CA policy must belong to root or the process user and must not be group- or world-writable. The issuer certificate must have CA:TRUE; when key usage is present, include keyCertSign and cRLSign.

```toml
# Client config.toml
[server_ca]
"terminal.example.org:50843" = "/etc/stpt/trust/server-ca-and-crls.pem"
```

Verify the CA independently before switching an address with a raw-key pin. Remove the old pin explicitly with `stpt trust remove HOST:PORT` and configure CA trust before connecting. CA mode uses the configured anchor, verifies the destination on every handshake and leaves `known_servers` untouched. The Server leaf must match the transport profile. The CA issuer policy is unchanged.

**User certificates.** Configure the user CA and explicit grants in the Server TOML. Each grant names one existing OS Account, the exact URI in the user certificate and a comma-separated list of rights from the per-key policy. For example, this grant permits listing Sessions:

```toml
[[user_ca]]
bundle = "/etc/stpt/trust/user-ca-and-crls.pem"
[[user_ca.grants]]
account = "alice"
uri = "urn:example:staff:alice"
rights = "list"
```

Issue an ML-DSA user leaf with digitalSignature, clientAuth and exactly one URI subjectAltName. The entire issued validity interval must be positive and at most 24 hours, including any backdating. URI matching is byte-for-byte and case-sensitive. Keep the user private key on the Client. Supply only the public leaf and intermediates in the chain file:

```sh
stpt sessions alice@terminal.example.org -i alice.key --user-certificate alice-chain.pem
```

The Client signs a fresh TLS exporter, Account, method, key and leaf digest. Reattach reads the user chain again and validates both credentials on the new Connection. A renewed Server leaf with the same public key keeps the same Server Identity fingerprint. A different public key creates a different identity for file resume.

**Revocation and renewal.** A chain can contain one leaf and up to three intermediates (48 KiB total DER). Publish complete direct issuer CRLs with both update times. Refresh them before `nextUpdate`. The Client rereads its Server CA bundle on every connection. The Server rereads `[[user_ca]]` and its bundles every two seconds. It installs the complete set of anchors, CRLs and grants together. A read, parse or policy error is logged and the last successfully loaded rules continue to apply. To remove all grants, publish a valid configuration with no `user_ca` entries. For a coordinated multi-file update, stage bundles under new names and atomically replace the configuration referencing them. Replacing the Server's own TLS chain requires a restart. Expiry and revocation are checked on new authentication; already authenticated Connections require separate termination for immediate withdrawal. CA private keys are used only by the issuer.

Use an OpenSSL build supporting ML-DSA for user and Server certificate requests.

```sh
openssl req -new -key id_ml_dsa -subj "/CN=alice" -out alice.csr
openssl req -in alice.csr -verify -noout
```

To export a private PKCS#8 v1 copy on the same machine, use `stpt cert export-key id_ml_dsa --out alice-csr.key`. The output path must be new. Send only the CSR to the issuer.

Before deployment, check public chains against the staged configuration:

```sh
stpt cert check server-chain.pem --server terminal.example.org:50843 --config client.toml
stpt cert check alice-chain.pem --account alice --right list --config server.toml
```

A successful check prints the leaf key fingerprint and earliest certificate or CRL deadline on the validated path. Account checks also show the matched URI and granted rights. Omit `--right` to inspect the grant, including `none`. Invalid chains, missing grants and denied required rights return a nonzero exit status. These checks run offline. A live login additionally verifies possession of the private key and availability of the OS account.

### Post-quantum Server authentication

The Server generates ML-DSA-65 for `transport_profile = "baseline"` (default) and ML-DSA-87 for `"enhanced"`. Optional `identity_algorithm` must agree (`"ml-dsa-65"` or `"ml-dsa-87"`). A mismatched or legacy Ed25519 key stops startup and remains intact.

For a legacy deployment or profile change, select a fresh `identity_key` path and remove any obsolete `identity_algorithm` setting. Run `stpt server --config PATH --fingerprint` and distribute the new fingerprint through an independent trusted channel. Start the new Server and select the same profile on the Client. For an existing raw pin run `stpt trust migrate HOST:PORT --fingerprint SHA256:...`. The Client checks the live TLS identity before replacing the pin. A failed check leaves the old pin intact. For first contact use `stpt sessions ACCOUNT@HOST:PORT --fingerprint SHA256:...`.

The Server proves its identity with a key, as an ssh host key. It creates the key at its first start, in `/etc/stpt/server_key` on Linux or `%PROGRAMDATA%\stpt\server_key` on Windows (setting `identity_key`), readable by its owner only; the Server refuses a key file that others can read.

`stpt server --fingerprint` prints the fingerprint of the key (and creates the key if there is none), for example `SHA256:Ab2wRB0yBlg7vMlVGGyOb2TjVLdVNyYGUNUmY/dw6hQ`. Give it to the users of the Server by a channel you trust.

<details>
<summary>How the Client checks the Server key</summary>

The Client remembers the key of every Server it trusts, in `known_servers` next to its configuration file:
- First connection: the Client shows the fingerprint and asks; type `yes` only if it equals, in full, the fingerprint you got from the administrator. Or pass that fingerprint with `--fingerprint`: then the Client checks it and does not ask. Without a terminal and without `--fingerprint` the Client refuses to connect.
- Later connections: the key must be the remembered one.
- Changed key: the Client refuses to connect and shows both fingerprints. Someone may be intercepting the connection, or the Server got a new key. For a planned rotation, use the signed transition below. For independent recovery, verify the new fingerprint with the administrator and use `stpt trust migrate` as described above.

#### Changing the destination port

Before upgrading, add the verified previous port to bare hosts in commands, automation, hand-written `known_servers` entries and `[server_ca]` keys. Older drafts inferred UDP 843. Use explicit `:843` to retain that destination. STPT never tries a fallback port.

Run `stpt trust list` before changing a destination. The Client identifies each Server by the host you specify and its effective UDP port. When a gateway translates ports, use the public port in Client commands, CA configuration and rotation proofs. Set the internal port in the Server's `listen` setting. Update UDP firewall rules and any service overrides. Restarting the Server ends its in-memory Sessions.

For a new raw-key address, verify the full fingerprint independently and run `stpt sessions ACCOUNT@HOST:PORT --fingerprint SHA256:FULL_FINGERPRINT`. Keep the old entry during the transition. A proof for the old port cannot enroll the new one. For CA trust, configure the exact new `HOST:PORT` in `[server_ca]` before connecting. A missing entry selects raw-key mode. Stop if a CA deployment unexpectedly prompts for a raw key.

#### Planned Server key rotation

1. On the Server, prepare a fresh private key for the same transport profile at a new path. For example, set `identity_key` in a separate Server configuration and run `stpt server --config NEW_CONFIG --fingerprint` to create it. Keep the current key available for signing.
2. Run `stpt rotation-proof HOST:PORT --old-key OLD_PATH --new-key NEW_PATH` on the Server. Give Clients the single public token printed on stdout. Issue a separate proof for each hostname or port that Clients have saved.
3. Switch the Server configuration to the new key and restart the Server. Restarting ends its in-memory Sessions.
4. On each Client run `stpt trust rotate HOST:PORT PROOF`. The Client verifies the old key's signature and confirms the running Server has the new private key before replacing its saved entry. Then connect as usual. A separately configured fingerprint must also be updated to the verified new fingerprint.

Use a fresh key for each transition. If the predecessor was compromised, verify the replacement fingerprint over an independent trusted channel. Signed proofs have no expiry.

`stpt trust list` shows the remembered Servers and their fingerprints.
</details>

# User key
Run `stpt keygen --label "alice laptop"`. This creates an ML-DSA-65 private key at `id_ml_dsa` in the Client configuration directory. Choose `--algorithm ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87` independently of the Server transport profile. Use `-i PATH` for another identity. Existing files are never overwritten.

`-i PATH` uses another key file. On Linux the key file must be readable by you only. Windows key files must have a trusted owner and a DACL that prevents ordinary other users from reading or changing them; SYSTEM and Administrators are trusted.

<details>
<summary>Allowing a key to log in to an Account</summary>

The administrator verifies the entire public line independently before authorizing it for a specific Account. The Client also prints its public line on raw-key refusal.

On the Server, the keys of the Account `alice` are in `/etc/stpt/authorized_keys/alice`, one per line, optionally followed by a label:
```
<complete-base64-ML-DSA-SPKI> alice-laptop
```
To restrict one key, prefix its public line with an allowlist. For example, `allow=list <complete-base64-ML-DSA-SPKI> observer` lets that key list Sessions and inspect their metadata. Replace `<complete-base64-ML-DSA-SPKI>` with the complete public key printed by `stpt keygen`. Another key for the same Account may have different rights.

The available rights are `create` (start a Session), `attach` (join an existing Session), `list`, `manage` (detach or terminate), `history`, `files`, `client-files` (reverse file access through this Attachment) and `forward`. Join rights with commas and no spaces. Use `allow=none` for authentication alone. Omit the prefix for the existing unrestricted behavior. Unknown rights or duplicate entries for a restricted key invalidate the entire Account file. Edits apply at the next login. Account policy, OS permissions and Client consent still apply. A key that can run arbitrary commands can use the OS privileges of the Account.

Only root may change these files: the directory and the files must belong to root and must not be writable by group or others (`chmod 755` for the directory, `644` for the files), otherwise the Server ignores them. A refused login tells the Client nothing about the reason; the Server log has it.
</details>

### Migrating user credentials to 0.7.28

1. Keep administrative access during the upgrade. Generate a fresh identity on each Client. Existing Ed25519 keys and FIDO2 descriptors cannot sign ML-DSA proofs. The Client never falls back to those files.
2. Stage a replacement authorized keys file per Account. Verify each new public line separately, explicitly grant the intended rights and retain the appropriate `allow=` prefixes. Remove all legacy and `fido2:` lines before installing the file atomically with the original owner and permissions. One invalid entry disables the whole file.
3. For certificate login, issue a new ML-DSA leaf to the authorized principal. Check each Account mapping and revocation policy. Never reuse a Server identity as a user key.
4. Upgrade both endpoints and test a fresh login. Session creator and attachment identifiers now use SHA-256 of the user SPKI. A new key has a different fingerprint. Session access still depends on Account and rights.

# Configuration
TOML files, optional; `--config PATH` uses another file.

| Role | Default file |
|---|---|
| Server, Linux | `/etc/stpt/server.toml` |
| Server, Windows | `%PROGRAMDATA%\stpt\server.toml` |
| Client, Linux | `~/.config/stpt/config.toml` (`$XDG_CONFIG_HOME/stpt/config.toml` if set) |
| Client, Windows | `%APPDATA%\stpt\config.toml` |

Command line options override the file. Unknown keys and invalid values are errors.

<details>
<summary>Server settings</summary>

```toml
transport_profile = "baseline"   # baseline or enhanced, must match the Client
listen = "[::]:50843"   # address and UDP port; IPv6 addresses in brackets; [::] also accepts IPv4
log_level = "info"    # error, warn, info, debug or trace; -v and -q override it
identity_key = "/etc/stpt/server_key"   # Server key file, created if missing
authorized_keys = "/etc/stpt/authorized_keys"   # directory of authorized user keys, one file per Account
max_file_channels = 8   # per Connection; 0 disables selection
max_file_size = 8589934592   # bytes per transfer, default 8 GiB
file_timeout = 60   # seconds without file-operation progress (1–86400)
exit_grace = 1   # seconds output is still sent after the program of a Session exited (0–60)
```
</details>

<details>
<summary>Client settings</summary>

```toml
transport_profile = "baseline"   # baseline or enhanced, must match the Server
detach_timeout = 3600   # seconds a new Session may stay without an Attachment, then it is terminated
max_file_size = 8589934592   # bytes per transfer, default 8 GiB
file_timeout = 60   # seconds without file-operation progress (1–86400)
reattach_timeout = 3600   # seconds `connect` keeps trying to attach again after a lost connection; 0: not at all
```
- Without `detach_timeout` a detached Session stays until it is terminated or the Server stops.
- The time of `detach_timeout` starts when the last Attachment ends, including after a lost connection, and restarts with every detach. With `0` the Session ends as soon as it has no Attachment.
- It is fixed when the Session is created (`connect` without `--attach`, `exec`): changing the file does not affect existing Sessions. The Server may apply a shorter time.
</details>

# Build
Requires Rust 1.100.1 or newer, installed with rustup (distribution packages are usually older), and a C compiler: `build-essential` on Debian, the Visual Studio Build Tools (C++) on Windows. The cryptographic library (AWS-LC) is compiled from C.

```
cargo build --release --locked
```

The program is `target/release/stpt` (`stpt.exe` on Windows).

## Debian 13 amd64

Install `debhelper` alongside the build prerequisites. From the repository root run `sh packaging/debian/build.sh` as a regular user. Install the printed path with `sudo apt install /absolute/path/to/package.deb`. The package includes both roles and leaves the Server disabled on first installation.

For Server use, set `listen` in `/etc/stpt/server.toml` (the package leaves it unset) and provision public keys under `/etc/stpt/authorized_keys/`. Run `sudo stpt server --fingerprint` to create the host key and obtain its fingerprint. Then run `sudo systemctl enable --now stpt.service`. Check logs with `sudo journalctl -u stpt.service`. Restart the service after changing the listen address.

On a disposable Debian system with systemd, iproute2 and no previous STPT installation, run `sudo sh packaging/debian/smoke.sh /absolute/path/to/package.deb` to test installation, startup, key permissions, restart and shutdown. It leaves the package installed and the service stopped.

[Program roadmap](docs_en/ROADMAP.md) · [Дорожная карта программы](docs_ru/ROADMAP-RU.md)

The Client keeps file permissions separate for each terminal Attachment (RF001, 0.4.2-0). Version 0.4.4-0 adds one-time approval for requests from inside a Session. Client-initiated transfers remain available with `stpt fs`.

### Choosing a Client from inside a Session

Run `stpt session attachments` in the remote shell to list the live Attachment IDs of that Session, one decimal ID per line. The Server-side binary must be on the shell's PATH or invoked by its installed path. A request can omit the target when exactly one Attachment is live. With several, specify the exact ID, including for a read-only terminal Attachment.

```text
stpt session attachments
stpt session read --attachment 2
stpt session create 4096 --attachment 2
stpt session mount --attachment 2
```

To enable file requests, open a second terminal on the Client and run `stpt consent`. Keep it open. In the local shell that will launch `stpt connect` or `stpt exec`, set the pairing file path printed by the consent terminal.

```sh
export STPT_CONSENT_FILE='/path/printed/by/stpt'
```

```powershell
$env:STPT_CONSENT_FILE = 'C:\path printed by stpt'
```

Only the selected Attachment receives the request. In the consent terminal, check the Server fingerprint, Account, Session, Attachment, operation and size for a create. Enter an absolute local path, review the selected path and type the displayed one-time answer. Press Enter to refuse. Without pairing, the Client leaves this service disabled.

Inside the Session, `stpt session read > received.bin` writes the verified contents to standard output. For a create, supply the declared number of bytes on standard input, for example `printf hello | stpt session create 5` in a POSIX shell. The Client publishes the new file only after checking length and BLAKE3. An existing destination is preserved. If the create result is lost after publication became possible, the caller reports an unknown outcome. Check the selected destination before starting a new request.

### Mounting a Client directory on a Linux Server

With the Linux Client paired to `stpt consent`, run the following inside the Session. If only one Attachment is live, omit `--attachment 2`.

```sh
directory=$(stpt session mount --attachment 2) && ls -la -- "$directory"
```

Select the absolute directory in the Client's second terminal and enter the displayed confirmation. Until revoked, processes in this Session can list names, inspect metadata and read regular files under the selected root. Other Attachments can drive those processes. Server administrators can keep copies. The mounted view is read-only, with execution disabled.

**To revoke**, press Enter in the consent terminal or stop `stpt consent`. Exiting the setup command leaves the mount available. Detaching the granting Attachment, ending the Session or detecting a lost Connection disconnects it. A silent network loss can take until the QUIC idle deadline to detect. Reconnecting requires a new request and confirmation.

The Linux Server backend requires root, usable `/dev/fuse`, `fusectl` and permission to create and enter private mount namespaces. The Linux Client uses `openat2` for confined access. If these requirements cannot be met the request fails. Windows retains individual read/create requests.

Each Linux Session's OS broker owns its mount namespace and releases the affected mount on revocation, granting Attachment loss or Session termination. Other Sessions keep their mounts. If the Server's FUSE worker exits during a read, the pending read fails and the Client closes the grant. An open file descriptor cannot keep the mount readable. See the [Tier RF scenario review](docs_en/RF_REVIEW.md).


## TCP port forwarding

Upgrade both endpoints together for forwarding with 0.7.31-0. This release
corrects the address encoding to match protocol §18.3. Earlier builds used
flat addresses and cannot exchange forwarding rules and flows with this build.

Forwarding runs without a terminal Session. A rule and its TCP connections end when their authenticated STPT Connection ends; there is no automatic reconnect or TCP replay. Ctrl+C stops the foreground command. QUIC migration preserves the existing Connection. The command prints the actual listener address, including an allocated port when `--bind` uses port 0.

```
stpt forward alice@server:PORT --mode local --bind 127.0.0.1:15432 --target db.internal:5432
stpt forward alice@server:PORT --mode remote --bind 127.0.0.1:8080 --target 127.0.0.1:3000
stpt forward alice@server:PORT --mode dynamic --bind 127.0.0.1:1080
```

Local mode listens on the Client and connects from the Server; remote mode listens on the Server and connects to the exact locally configured Client target. Dynamic mode is a restricted SOCKS5 CONNECT proxy with domain resolution on the Server. Applications must request proxy-side DNS themselves (for example, a SOCKS hostname mode); local application DNS is not prevented. SOCKS BIND, UDP, local Unix sockets and SOCKS authentication methods other than no-authentication are unsupported.

Forwarding is disabled by default. The Server operator explicitly grants modes and numeric networks/ports for each Account in `server.toml`, for example:

```toml
[forwarding.accounts.alice]
local = true
remote = true
dynamic = true
targets = [{ network = "127.0.0.0/8", ports = [5432, 8080] }, { network = "10.0.0.0/8", ports = [5432] }]
binds = [{ network = "127.0.0.1/32", ports = [8080] }]
# Optional exact DNS-name allowlist, checked before resolution:
names = ["db.internal", "localhost"]
# Optional remote-listener source filter:
ingress = ["127.0.0.0/8", "::1/128"]
```

Omitting `ports` allows all TCP ports in that network; an empty list allows none. A remote ephemeral bind needs authorization for port 0 and for the actual allocated port; omitting `ports` is one way to grant both. Missing mode flags are false; missing target/bind lists grant no access. Omitting `names` imposes no additional name filter; every resolved numeric candidate still requires a matching target network and port. DNS queries are absolute, without search suffixes. Configuration is read at startup; restart to change or revoke administrator policy, ending existing Connections.

Local and remote listeners require an explicit numeric `--bind`. Non-loopback exposure additionally requires `--allow-non-loopback`; an exposed SOCKS listener also requires `--ingress CIDR` (repeatable). Anyone permitted to reach an exposed SOCKS listener can use its Account's forwarding authority. Remote ingress is configured on the Server, rather than through Client `--ingress`. IPv6 listeners are IPv6-only; use a separate command for IPv4. IPv6 scopes and Unicode DNS names are unsupported; provide ASCII A-label names.

Server target filters apply to local/dynamic mode. Remote mode delegates the destination to the Client, so disable remote mode if that delegation is unsuitable. An authorized terminal alone does not enable forwarding. Unix socket creation and DNS run in same-binary helpers under the Account credentials, without its shell; Windows uses its already supported current Account/token. Neither platform substitutes service privileges when access is denied. External TCP legs are not encrypted by STPT and target services still need their own authentication.

The CLI currently runs one rule per command/Connection. Protocol/runtime budgets support several rules on a Connection. Defaults: 8 rules/64 flows per Connection, 32/256 per Account, 256/2048 per Server, and 64 concurrent native DNS/socket helpers. Rule/flow opening and SOCKS handshake have 10-second deadlines; blocked data work has a 60-second progress deadline. Healthy idle TCP flows have no service idle timeout. Queues and admissions are bounded; cancellation does not retry a target connection.

The [Tier RG scenario review](docs_en/RG_REVIEW.md) records 0.5.0-1 cancellation, quota and timeout fixes, foreground route monitoring and all 41 acceptance scenarios. DNS permissions reject disallowed ports before resolution; exact name allowlists use canonical lowercase ASCII names (one optional final root dot is normalized).

## Server audit

Enable the metadata journal in the Server TOML configuration. On Linux, provision an administrator-owned directory on a local filesystem (for example, `install -d -m 0700 /var/log/stpt` as root). Run the Server as root and authorize non-root Session Accounts.

```toml
[audit]
directory = "/var/log/stpt"
mandatory = true
segment_bytes = 8388608
```

On Windows, put only `[audit]` and `mandatory = true` in the ordinary Server's configuration. Start the Server with its usual non-elevated token. Within 60 seconds, run the following command elevated, using the PID of the Server you started and a local directory owned by Administrators or SYSTEM with an administrator-only DACL. The collector owns the directory and retention settings.

```powershell
stpt audit-collector --server-pid <PID> --directory C:\ProgramData\STPT-audit --segment-bytes 8388608
```

The writer retains the current segment (`events`) and one previous segment (`events.previous`). Each defaults to 8 MiB, with a minimum configured limit of 4096 bytes. Keep the Server's diagnostic output in a protected service destination to receive journal failure notifications. Omit the audit table to disable the facility. With the table present, `mandatory` defaults to false. Startup checks the sink in either mode. During operation, mandatory mode refuses new audited actions when persistence cannot be confirmed. Revocation, detach and termination still proceed. See the [record format and failure behavior](docs_en/ARCHITECTURE.md#24-server-audit-rh001).

## Terminal recording

Recording is off by default. Before enabling it, tell each affected Account which output will be recorded, who can read it, and the retention limits. Programs can print secrets even when terminal echo is off. The recording includes output while the Session is detached.

Configure the Server audit journal above to record policy changes. Add the following to the Server configuration to start the recorder on Linux. Provision a separate root-owned directory with mode 0700. The absolute configuration path must also be root-controlled.

```toml
[recording]
directory = "/var/log/stpt-transcripts"
max_bytes = 8388608
disclosed_output_accounts = ["alice"]
```

On Windows the recording table takes only `disclosed_output_accounts`. The ordinary Server needs read access to the administrator-owned configuration file and its parent directory. Grant write access only to Administrators and SYSTEM. Start the audit collector first, then start the following command elevated with a separate administrator-only directory.

```powershell
stpt recording-collector --server-pid <PID> --directory C:\ProgramData\STPT-transcripts --max-bytes 8388608
```

Start with an empty account list to enable recording later without restarting the Server. Atomically replace the configuration to add or remove an Account. The Server checks the list every 250 ms. Removal takes effect when the Server applies the policy. A missing, invalid or unprotected policy disables capture. Restart to change the storage settings.

Authorized local administrators can review the ASCII file `transcript`. Each line labels the Account (base64url), Session and output stream. Control characters and non-ASCII bytes appear as `%HH`, a literal percent sign appears as `%25`, and a dot appears as `%2E`. Treat the escaped text as the display form. Native PTY input and piped stdin produce no input records. Shell history is independent.

The writer retains a single segment up to 8 MiB by default (minimum 64 KiB). It discards the old segment on size rollover or after 24 hours from file creation, including during idle checks. Use a filesystem that reports file creation time. Arrange equivalent expiration and access controls for backups and for storage while the service is offline. Protect the Server diagnostic destination to receive loss notifications.

## Session command history

Use `stpt history alice@host:PORT SESSION` to read retained commands without attaching. Supply a Session ID, unique prefix or name. The Client prints an entry ID followed by escaped text. A multiline command occupies one output line.

**Keep secrets out of submitted commands.** Use the program's private password prompt or its secret-input facility. A literal password, token or API key in an ordinary visible argument can appear verbatim in history. STPT has no automatic secret redaction. The shell integration must omit the entire command if it is private, history-suppressed, contains any input entered with echo off, or lacks affirmative evidence for the whole line.

Collection and reading are disabled by default. Before enabling collection, inform the affected users about collection, readers and retention. Configure the protected Server configuration and audit journal described above, then add:

```toml
[history]
disclosed_collect_accounts = ["alice"]
read_accounts = ["alice"]
```

On Windows, start `stpt history-collector --server-pid <PID>` elevated after the audit collector (and recording collector when enabled). Each new eligible Session receives a local reporting endpoint. Its shell editor must call the [Linux callback](src/history/stpt_history.py) or [Windows callback](src/history/stpt_history.ps1) inside the original Session leader after submission. Pass actual booleans for submission, shell history eligibility and affirmative echo evidence for every fragment. Leave collection off for editors that cannot supply that evidence. Stock shells without this integration produce an empty history. Terminal output, prompt markers and keystrokes cannot populate it.

Only the authenticated owner can read, while the Account is in `read_accounts`. Removing an Account from that list revokes subsequent page releases once the policy reloads. Entries can survive disconnect and detach. Each Session retains at most 256 entries, 256 KiB of encrypted records and 24 hours of history. Removing the Session or restarting the Server discards access.
