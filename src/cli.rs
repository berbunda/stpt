//! Command line interface: one explicit subcommand per operation.
//!
//! Local utilities share the same command tree as the Client and Server.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{ArgAction, Args, CommandFactory, Parser, Subcommand};

use crate::destination::{Address, Destination};
use crate::error::Error;
use crate::identity::Fingerprint;
use crate::{client, server};

/// Secure terminal access over QUIC.
#[derive(Debug, Parser)]
#[command(name = "stpt", version, propagate_version = true)]
pub struct Cli {
    #[command(flatten)]
    pub common: Common,

    #[command(subcommand)]
    pub command: Command,
}

/// Options of both roles, accepted before or after the subcommand.
#[derive(Debug, Args)]
pub struct Common {
    /// Configuration file instead of the default one
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// More log messages: -v info, -vv debug, -vvv trace
    #[arg(short, long, global = true, action = ArgAction::Count)]
    pub verbose: u8,

    /// Log errors only
    #[arg(short, long, global = true)]
    pub quiet: bool,
}

impl Cli {
    /// Parses the command line; a usage error exits with 2.
    pub fn parse_args() -> Self {
        Self::parse().validate().unwrap_or_else(|e| e.exit())
    }

    /// Checks that clap cannot express: `conflicts_with` misses global options
    /// given on different levels (`-q server -v`).
    fn validate(self) -> Result<Self, clap::Error> {
        #[cfg(windows)]
        if matches!(self.command, Command::Service)
            && !self.common.config.as_ref().is_some_and(|p| p.is_absolute())
        {
            return Err(Self::command().error(
                ErrorKind::InvalidValue,
                "service requires --config with an absolute path",
            ));
        }
        if self.common.quiet && self.common.verbose > 0 {
            return Err(Self::command().error(
                ErrorKind::ArgumentConflict,
                "--quiet cannot be used with --verbose",
            ));
        }
        Ok(self)
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the Server under Windows Service Control Manager (requires absolute --config)
    #[cfg(windows)]
    Service,
    /// Create a new directory with section 1 manuals for this build
    Man { dir: PathBuf },
    /// Print a shell completion script to standard output
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Serve TLS CertificateVerify requests under the identity-key owner's OS account
    #[cfg(any(target_os = "linux", windows))]
    TlsSigner {
        /// Print the identity fingerprint and exit
        #[arg(long)]
        fingerprint: bool,
    },
    /// Write protected audit records from one local Windows Server (elevated collector)
    #[cfg(windows)]
    AuditCollector {
        #[arg(long)]
        server_pid: u32,
        #[arg(long)]
        directory: PathBuf,
        #[arg(long, default_value_t = 8 * 1024 * 1024)]
        segment_bytes: u64,
    },
    /// Persist terminal recordings for one Windows Server (elevated collector)
    #[cfg(windows)]
    RecordingCollector {
        #[arg(long)]
        server_pid: u32,
        #[arg(long)]
        directory: PathBuf,
        #[arg(long, default_value_t = crate::audit::recording::LIMIT)]
        max_bytes: u64,
    },
    /// Hold the volatile history encryption key for one Windows Server (elevated)
    #[cfg(windows)]
    HistoryCollector {
        #[arg(long)]
        server_pid: u32,
    },
    /// Inspect certificate chains and configured authorization offline
    Cert {
        #[command(subcommand)]
        action: CertAction,
    },
    /// Sign a planned Server key transition and print its public proof
    RotationProof {
        #[arg(value_name = "HOST:PORT")]
        address: Address,
        /// Existing predecessor private key
        #[arg(long)]
        old_key: PathBuf,
        /// Fresh successor private key
        #[arg(long)]
        new_key: PathBuf,
    },
    /// Create a private ML-DSA user key and print its authorized keys line
    Keygen {
        /// New private key path (defaults to the Client's usual identity)
        #[arg(short = 'i', long, value_name = "PATH")]
        identity: Option<PathBuf>,
        /// ML-DSA parameter set for the new user identity
        #[arg(long, default_value="ml-dsa-65", value_parser=["ml-dsa-44","ml-dsa-65","ml-dsa-87"])]
        algorithm: String,
        /// Optional label for the public key
        #[arg(long, value_parser = crate::authorized::validate_label)]
        label: Option<String>,
    },
    /// Review Client file requests in this trusted local terminal
    Consent,
    /// Request access to Client files from inside the current Session
    Session {
        #[command(subcommand)]
        action: crate::session_local::Action,
    },
    /// Run the Server
    Server {
        /// Address and UDP port to listen on (required unless configured)
        #[arg(long, value_name = "ADDR:PORT")]
        listen: Option<SocketAddr>,

        /// Print the fingerprint of the Server key and exit; creates the key if missing
        #[arg(long, conflicts_with = "listen")]
        fingerprint: bool,
    },

    #[command(flatten)]
    Client(ClientCommand),
}

#[derive(Debug, Subcommand)]
pub enum CertAction {
    /// Write a private PKCS#8 v1 copy of an existing ML-DSA key for OpenSSL
    ExportKey {
        key: PathBuf,
        /// New private file (must not already exist)
        #[arg(long)]
        out: PathBuf,
    },
    /// Validate a public PEM chain against the staged client or server configuration
    Check {
        #[arg(value_name = "CHAIN.pem")]
        chain: PathBuf,
        /// Check Server identity using the Client configuration for HOST:PORT
        #[arg(long, conflicts_with = "account", required_unless_present = "account")]
        server: Option<Address>,
        /// Check the mapped Account and certificate rights using Server configuration
        #[arg(long, required_unless_present = "server")]
        account: Option<String>,
        /// Also require this specific configured STPT right
        #[arg(long, requires = "account")]
        right: Option<crate::authorized::Right>,
    },
}

impl CertAction {
    fn run(self, common: &Common) -> Result<ExitCode, Error> {
        use rustls::pki_types::{ServerName, UnixTime};
        use std::io::{self, Write};
        let (chain, server, account, right) = match self {
            Self::ExportKey { key, out } => {
                crate::auth::UserKey::export_pkcs8v1(&key, &out)?;
                return Ok(ExitCode::SUCCESS);
            }
            Self::Check {
                chain,
                server,
                account,
                right,
            } => (chain, server, account, right),
        };
        let chain = crate::pki::chain(&chain).map_err(Error::Certificate)?;
        let mut out = io::stdout().lock();
        let verified = if let Some(address) = server {
            let (config, _) = crate::config::load_client(common.config.as_deref())?;
            let bundle = config.ca_for(&address)?.ok_or_else(|| {
                Error::Certificate(io::Error::other("no CA configured for this address"))
            })?;
            let authority = crate::pki::Authority::load(&bundle).map_err(Error::Certificate)?;
            let name = ServerName::try_from(address.host.as_str())
                .map_err(|_| Error::Certificate(io::Error::other("invalid TLS reference name")))?;
            let verified = authority
                .verify(&chain[0], &chain[1..], Some(&name), UnixTime::now())
                .map_err(Error::Certificate)?;
            if verified.key.server_algorithm() != Some(config.transport_profile.algorithm()) {
                return Err(Error::Certificate(io::Error::other(
                    "Server certificate does not match transport_profile",
                )));
            }
            writeln!(out, "Server: {address}").map_err(Error::Terminal)?;
            verified
        } else {
            let account = account.expect("clap requires an Account or Server");
            let path = common
                .config
                .clone()
                .unwrap_or_else(crate::config::server_path);
            let rules = crate::authorized::CaRules::load(
                crate::config::load_ca_policy(&path)?,
                &Default::default(),
            )
            .map_err(Error::Certificate)?;
            let (verified, rights) = rules.check(&account, &chain).map_err(Error::Certificate)?;
            writeln!(
                out,
                "Account: {}\nURI: {}\nRights: {rights}",
                account.escape_default(),
                verified
                    .uri
                    .as_deref()
                    .expect("verified user URI")
                    .escape_default()
            )
            .map_err(Error::Terminal)?;
            if right.is_some_and(|r| !rights.permits(r)) {
                return Err(Error::Certificate(io::Error::other(
                    "requested right is not granted",
                )));
            }
            verified
        };
        let until = x509_parser::time::ASN1Time::from_timestamp(verified.until)
            .map_err(|_| Error::Certificate(io::Error::other("invalid validation deadline")))?;
        writeln!(
            out,
            "Fingerprint: {}\nEarliest certificate/CRL deadline: {until}",
            verified.key.fingerprint()
        )
        .map_err(Error::Terminal)?;
        Ok(ExitCode::SUCCESS)
    }
}

/// Help text of the commands that create a Session (DECISIONS.md: the user is expected
/// to know that Sessions outlive the window).
const DETACH_NOTE: &str = "Closing the window or losing the connection only detaches: the \
    Session keeps running on the Server, and detached Sessions accumulate. List them with \
    `stpt sessions`, attach with `stpt connect --attach`, end them with `stpt terminate`. \
    The setting `detach_timeout` of the Client configuration ends a new Session after that \
    many seconds without an Attachment.";

/// Subcommands of the Client role.
#[derive(Debug, Subcommand)]
pub enum ClientCommand {
    /// Forward TCP ports without a terminal Session (stops on Connection loss)
    Forward {
        #[command(flatten)]
        remote: Remote,
        #[command(flatten)]
        options: Box<crate::forwarding::runtime::Options>,
    },
    /// Transfer files and manage Server files (no terminal Session)
    Fs {
        #[command(subcommand)]
        action: Box<FsAction>,
    },
    /// Open an interactive terminal in a new or an existing Session
    #[command(after_help = DETACH_NOTE)]
    Connect {
        #[command(flatten)]
        remote: Remote,

        /// Attach to an existing Session instead of creating one
        #[arg(long, value_name = "SESSION")]
        attach: Option<String>,

        /// Name of the new Session: 1–64 letters, digits, `.`, `_`, `-`, starting with a
        /// letter or digit
        #[arg(long, conflicts_with = "attach", value_parser = session_name)]
        name: Option<String>,

        /// Detach all other Attachments of the Session first
        #[arg(long, requires = "attach")]
        takeover: bool,

        /// Receive output only
        #[arg(long, requires = "attach")]
        read_only: bool,

        /// Require bidirectional PTY cover traffic, including while idle
        #[arg(long, conflicts_with = "read_only")]
        terminal_cover: bool,
    },

    /// Run a command in a new Session
    #[command(after_help = DETACH_NOTE)]
    Exec {
        #[command(flatten)]
        remote: Remote,

        /// Pass the arguments unchanged, without splitting or expansion by the shell
        #[arg(long)]
        no_shell: bool,

        /// Command and its arguments
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Read retained shell-reported commands of a Session
    History {
        #[command(flatten)]
        remote: Remote,
        /// Session ID, unique prefix or name
        session: String,
    },

    /// List the Sessions of the Account
    Sessions {
        #[command(flatten)]
        remote: Remote,
    },

    /// Detach Attachments of a Session
    Detach {
        #[command(flatten)]
        remote: Remote,

        /// Session ID, unique ID prefix or name
        #[arg(value_name = "SESSION")]
        session: String,

        #[command(flatten)]
        target: DetachTarget,
    },

    /// Terminate a Session
    Terminate {
        #[command(flatten)]
        remote: Remote,

        /// Session ID, unique ID prefix or name
        #[arg(value_name = "SESSION")]
        session: String,

        /// Kill the processes at once, without the grace period
        #[arg(long)]
        force: bool,
    },

    /// Manage the trusted Server keys
    Trust {
        #[command(subcommand)]
        action: TrustAction,
    },
}

#[derive(Debug, Args)]
pub struct FsPath {
    #[command(flatten)]
    pub remote: Remote,
    /// Absolute POSIX or Windows drive path on the Server (no shell expansion)
    pub path: OsString,
}
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum FileHash {
    Blake3,
    Sha256,
}
impl FileHash {
    pub fn id(self) -> u64 {
        match self {
            Self::Blake3 => 1,
            Self::Sha256 => 2,
        }
    }
}
#[derive(Debug, Subcommand)]
pub enum FsAction {
    /// Download one regular file; destination must be a file path
    Pull {
        #[command(flatten)]
        target: FsPath,
        local: PathBuf,
        #[arg(long)]
        replace: bool,
        #[arg(long, value_enum, default_value = "blake3")]
        hash: FileHash,
        /// Private resume-state directory; rerun the same command to resume
        #[arg(long, value_name = "DIRECTORY")]
        resume_state: Option<PathBuf>,
    },
    /// Upload one regular file to an absolute Server path
    Push {
        #[command(flatten)]
        remote: Remote,
        local: PathBuf,
        path: OsString,
        #[arg(long)]
        replace: bool,
        #[arg(long, value_enum, default_value = "blake3")]
        hash: FileHash,
        /// Private resume-state directory; rerun the same command to resume
        #[arg(long, value_name = "DIRECTORY")]
        resume_state: Option<PathBuf>,
    },
    /// Inspect a directory entry without following its final symlink
    Stat {
        #[command(flatten)]
        target: FsPath,
        /// Append mtime, POSIX mode and Windows read-only columns
        #[arg(long)]
        metadata: bool,
    },
    /// List one directory (not recursive)
    List {
        #[command(flatten)]
        target: FsPath,
        /// Append mtime, POSIX mode and Windows read-only columns
        #[arg(long)]
        metadata: bool,
    },
    /// Create one directory; parents must already exist
    Mkdir(FsPath),
    /// Remove one entry or empty directory (not recursive)
    Remove(FsPath),
    /// Atomically rename an entry; no cross-filesystem fallback
    Rename {
        #[command(flatten)]
        target: FsPath,
        #[arg(id = "new_path", value_name = "DESTINATION")]
        destination: OsString,
        #[arg(long)]
        replace: bool,
    },
}

/// Server of a Client command and how its key is verified at first contact.
#[derive(Debug, Args)]
pub struct Remote {
    #[arg(skip)]
    pub transport_profile: crate::tls::TransportProfile,
    /// PEM user certificate chain for x509-ml-dsa authentication
    #[arg(long)]
    pub user_certificate: Option<PathBuf>,
    #[arg(skip)]
    pub server_ca: Option<PathBuf>,
    /// Account on the Server and Server address (explicit port required)
    #[arg(value_name = "ACCOUNT@HOST:PORT")]
    pub destination: Destination,

    /// Expected fingerprint of the Server key, obtained out of band
    #[arg(long, value_name = "SHA256:...")]
    pub fingerprint: Option<Fingerprint>,

    /// Require the baseline profile (ML-DSA-65)
    #[arg(long = "require-ml-dsa-65")]
    pub require_ml_dsa_65: bool,

    /// User key file [default: id_ml_dsa next to the Client configuration]
    #[arg(short, long, value_name = "PATH")]
    pub identity: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum TrustAction {
    /// List the trusted Server keys
    List,

    /// Verify a signed transition and the live successor before replacing the saved key
    Rotate {
        #[arg(value_name = "HOST:PORT")]
        address: Address,
        /// Public Base64 token printed by rotation-proof
        proof: String,
    },
    /// Replace an existing pin after verifying an independently obtained fingerprint
    Migrate {
        #[arg(value_name = "HOST:PORT")]
        address: Address,
        #[arg(long, value_name = "SHA256:...")]
        fingerprint: Fingerprint,
    },
    /// Remove the trusted key of a Server
    Remove {
        /// Server address (explicit port required)
        #[arg(value_name = "HOST:PORT")]
        address: Address,
    },
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct DetachTarget {
    /// Detach all Attachments
    #[arg(long)]
    pub all: bool,

    /// Detach the Attachment with this ID
    #[arg(long, value_name = "ATTACHMENT")]
    pub id: Option<u64>,
}

fn session_name(name: &str) -> Result<String, &'static str> {
    if crate::terminal::valid_name(name) {
        Ok(name.to_owned())
    } else {
        Err("1–64 letters, digits, '.', '_' or '-', starting with a letter or digit")
    }
}

pub fn run(cli: Cli) -> Result<ExitCode, Error> {
    match cli.command {
        #[cfg(windows)]
        Command::Service => crate::windows_service::dispatch(cli.common).map_err(Error::Signals),
        Command::Man { dir } => {
            std::fs::create_dir(&dir).map_err(Error::CliOutput)?;
            clap_mangen::generate_to(Cli::command(), dir).map_err(Error::CliOutput)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Completions { shell } => {
            use std::io::Write;
            // Generate in memory so a closed stdout cannot panic inside the generator.
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "stpt", &mut script);
            std::io::stdout()
                .write_all(&script)
                .map_err(Error::CliOutput)?;
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(windows)]
        Command::HistoryCollector { server_pid } => {
            crate::audit::windows::history_collector(server_pid).map_err(Error::Audit)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Cert { action } => action.run(&cli.common),
        Command::RotationProof {
            address,
            old_key,
            new_key,
        } => {
            use std::io::Write;
            let proof = crate::rotation::issue(&address, &old_key, &new_key)?;
            writeln!(std::io::stdout().lock(), "{proof}").map_err(Error::Terminal)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Keygen {
            identity,
            label,
            algorithm,
        } => {
            use std::io::Write;
            let path = client::user_key_path(identity)?;
            let public = crate::auth::UserKey::create(&path, &algorithm)
                .map_err(Error::UserKey)?
                .public_key()
                .to_base64();
            let mut out = std::io::stdout().lock();
            match label {
                Some(label) => writeln!(out, "{public} {label}"),
                None => writeln!(out, "{public}"),
            }
            .map_err(Error::Terminal)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Consent => crate::consent::run().map_err(Error::SessionLocal),
        #[cfg(windows)]
        Command::AuditCollector {
            server_pid,
            directory,
            segment_bytes,
        } => {
            crate::audit::windows::collect(server_pid, directory, segment_bytes)
                .map_err(Error::Audit)?;
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(windows)]
        Command::RecordingCollector {
            server_pid,
            directory,
            max_bytes,
        } => {
            crate::audit::windows::collect_service(server_pid, directory, max_bytes, true)
                .map_err(Error::Audit)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Session { action } => {
            crate::session_local::run(action).map_err(Error::SessionLocal)
        }
        #[cfg(any(target_os = "linux", windows))]
        Command::TlsSigner { fingerprint } => {
            crate::tls_signer::run(cli.common.config.as_deref(), fingerprint)
        }
        Command::Server {
            listen,
            fingerprint,
        } => server::run(listen, fingerprint, &cli.common),
        Command::Client(command) => client::run(command, &cli.common),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use clap::error::ErrorKind;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("stpt").chain(args.iter().copied()))?.validate()
    }

    fn err_kind(args: &[&str]) -> ErrorKind {
        parse(args).unwrap_err().kind()
    }

    #[test]
    fn definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[cfg(windows)]
    #[test]
    fn service_requires_absolute_config() {
        assert!(parse(&["service"]).is_err());
        assert!(parse(&["service", "--config", "server.toml"]).is_err());
        assert!(parse(&["service", "--config", r"C:\STPT Files\server.toml"]).is_ok());
    }

    #[test]
    fn fs_commands_are_explicit_and_have_remote_options() {
        for command in ["stat", "list", "mkdir", "remove"] {
            assert!(
                parse(&[
                    "fs",
                    command,
                    "alice@host:2222",
                    "/tmp/file",
                    "--fingerprint",
                    "SHA256:mskzIR8pKPbyewk8I+WgXjvBQaQbFA9RwVO8MvQ0apc"
                ])
                .is_ok()
            );
        }
        assert!(
            parse(&[
                "fs",
                "push",
                "alice@host:2222",
                "local",
                "/remote",
                "--hash",
                "sha256"
            ])
            .is_ok()
        );
        assert!(
            parse(&[
                "fs",
                "pull",
                "alice@host:2222",
                "/remote",
                "local",
                "--replace"
            ])
            .is_ok()
        );
        assert!(
            parse(&[
                "fs",
                "rename",
                "alice@host:2222",
                "/old",
                "/new",
                "--replace"
            ])
            .is_ok()
        );
        assert!(parse(&["fs", "remove", "alice@host:2222", "/remote", "--recursive"]).is_err());
    }

    #[test]
    fn help_says_that_closing_the_window_detaches() {
        for name in ["connect", "exec"] {
            let mut cli = Cli::command();
            let command = cli.find_subcommand_mut(name).unwrap();
            for help in [command.render_help(), command.render_long_help()] {
                let help = help.to_string();
                let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
                assert!(help.contains("Closing the window"), "{name}: {help}");
                assert!(help.contains("detach_timeout"), "{name}: {help}");
            }
        }
    }

    #[test]
    fn server_listen() {
        let cli = parse(&["server", "--listen", "[::]:843"]).unwrap();
        assert!(matches!(cli.command, Command::Server { listen: Some(a), .. } if a.port() == 843));
        assert!(matches!(
            parse(&["server"]).unwrap().command,
            Command::Server {
                listen: None,
                fingerprint: false
            }
        ));
        assert!(matches!(
            parse(&["server", "--fingerprint"]).unwrap().command,
            Command::Server {
                fingerprint: true,
                ..
            }
        ));
    }

    #[test]
    fn config_before_or_after_subcommand() {
        for args in [
            &["--config", "a.toml", "server"][..],
            &["server", "--config", "a.toml"],
            &["connect", "alice@host:2222", "--config", "a.toml"],
        ] {
            let cli = parse(args).unwrap();
            assert_eq!(cli.common.config, Some(PathBuf::from("a.toml")), "{args:?}");
        }
        assert_eq!(parse(&["server"]).unwrap().common.config, None);
    }

    #[test]
    fn verbosity() {
        assert_eq!(parse(&["-vv", "server"]).unwrap().common.verbose, 2);
        assert_eq!(
            parse(&["server", "-v", "-v", "-v"]).unwrap().common.verbose,
            3
        );
        assert!(parse(&["server", "-q"]).unwrap().common.quiet);
        assert_eq!(
            err_kind(&["-q", "server", "-v"]),
            ErrorKind::ArgumentConflict
        );
        assert_eq!(err_kind(&["server", "-qv"]), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn other_subcommands_select_client() {
        let cases: [&[&str]; 5] = [
            &["connect", "alice@host:2222"],
            &["exec", "alice@host:2222", "true"],
            &["sessions", "alice@host:2222"],
            &["detach", "alice@host:2222", "work", "--all"],
            &["terminate", "alice@host:2222", "work"],
        ];
        for args in cases {
            assert!(
                matches!(parse(args).unwrap().command, Command::Client(_)),
                "{args:?}"
            );
        }
    }

    #[test]
    fn connect_new_and_attach() {
        let cli = parse(&["connect", "alice@host:2222", "--name", "work"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Client(ClientCommand::Connect {
                attach: None,
                name: Some(_),
                ..
            })
        ));

        let cli = parse(&[
            "connect",
            "alice@host:2222",
            "--attach",
            "work",
            "--takeover",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Client(ClientCommand::Connect {
                attach: Some(_),
                takeover: true,
                ..
            })
        ));
    }

    #[test]
    fn connect_conflicts() {
        assert!(parse(&["connect", "alice@host:2222", "--terminal-cover"]).is_ok());
        assert_eq!(
            err_kind(&[
                "connect",
                "alice@host:2222",
                "--attach",
                "s",
                "--read-only",
                "--terminal-cover"
            ]),
            ErrorKind::ArgumentConflict
        );
        assert_eq!(
            err_kind(&["connect", "alice@host:2222", "--attach", "s", "--name", "n"]),
            ErrorKind::ArgumentConflict
        );
        assert_eq!(
            err_kind(&["connect", "alice@host:2222", "--takeover"]),
            ErrorKind::MissingRequiredArgument
        );
        assert_eq!(
            err_kind(&["connect", "alice@host:2222", "--read-only"]),
            ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn invalid_destination() {
        assert_eq!(err_kind(&["connect", "host"]), ErrorKind::ValueValidation);
    }

    #[test]
    fn exec_keeps_command_arguments() {
        let cli = parse(&["exec", "alice@host:2222", "ls", "-la", "/tmp"]).unwrap();
        let Command::Client(ClientCommand::Exec {
            command, no_shell, ..
        }) = cli.command
        else {
            panic!()
        };
        assert_eq!(command, ["ls", "-la", "/tmp"]);
        assert!(!no_shell);

        let cli = parse(&["exec", "alice@host:2222", "--no-shell", "--", "ls", "-la"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Client(ClientCommand::Exec { no_shell: true, .. })
        ));

        assert_eq!(
            err_kind(&["exec", "alice@host:2222"]),
            ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn detach_needs_exactly_one_target() {
        assert!(parse(&["detach", "alice@host:2222", "work", "--all"]).is_ok());
        assert!(parse(&["detach", "alice@host:2222", "work", "--id", "3"]).is_ok());
        assert_eq!(
            err_kind(&["detach", "alice@host:2222", "work"]),
            ErrorKind::MissingRequiredArgument
        );
        assert_eq!(
            err_kind(&["detach", "alice@host:2222", "work", "--all", "--id", "3"]),
            ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn fingerprint_option() {
        let fp = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
        let cli = parse(&["connect", "alice@host:2222", "--fingerprint", fp]).unwrap();
        let Command::Client(ClientCommand::Connect { remote, .. }) = cli.command else {
            panic!()
        };
        assert_eq!(remote.fingerprint.unwrap().to_string(), fp);
        assert!(parse(&["exec", "alice@host:2222", "--fingerprint", fp, "ls"]).is_ok());
        assert_eq!(
            err_kind(&[
                "connect",
                "alice@host:2222",
                "--fingerprint",
                "SHA256:47DEQpj8"
            ]),
            ErrorKind::ValueValidation
        );
    }

    #[test]
    fn trust_commands() {
        assert!(matches!(
            parse(&["trust", "list"]).unwrap().command,
            Command::Client(ClientCommand::Trust {
                action: TrustAction::List
            })
        ));
        let cli = parse(&["trust", "remove", "Host.Example:900"]).unwrap();
        let Command::Client(ClientCommand::Trust {
            action: TrustAction::Remove { address },
        }) = cli.command
        else {
            panic!()
        };
        assert_eq!(address.to_string(), "host.example:900");
        assert_eq!(
            err_kind(&["trust", "remove"]),
            ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn terminate_force() {
        let cli = parse(&["terminate", "alice@host:2222", "work", "--force"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Client(ClientCommand::Terminate { force: true, .. })
        ));
    }
}
