//! OS-protected endpoints for two live registrations in the RJ001 prototype.
use super::{ACCOUNT, Peer, Registered};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod os;
#[cfg(windows)]
#[path = "windows.rs"]
mod os;

pub(super) struct Fixture {
    dir: PathBuf,
    authority: os::Endpoint,
}

impl Fixture {
    pub(super) fn new() -> Self {
        let mut random = [0; 8];
        SystemRandom::new().fill(&mut random).unwrap();
        let dir =
            std::env::temp_dir().join(format!("stpt-iso-{:016x}", u64::from_be_bytes(random)));

        os::prepare(&dir);
        let authority = os::Endpoint::new(&dir, "authority", None);
        Self { dir, authority }
    }
    pub(super) fn key_path(&self) -> PathBuf {
        self.dir.join("server.key")
    }
    pub(super) fn authority(&self, policy: &str) -> Peer {
        let client = os::connect(&self.dir, "authority").unwrap();
        let server = self.authority.accept();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["os-authority", policy])
            .stdin(Stdio::from(client.try_clone().unwrap()))
            .stdout(Stdio::from(client))
            .spawn()
            .unwrap();
        Peer {
            child,
            input: Box::new(server.try_clone().unwrap()),
            output: Box::new(server),
        }
    }
    pub(super) fn verify(&self, bindings: [&Registered; 2], authority: &mut Peer, signer: u32) {
        let endpoints = [
            os::Endpoint::new(&self.dir, "a", Some(0)),
            os::Endpoint::new(&self.dir, "b", Some(1)),
        ];
        let pids = [std::process::id(), authority.child.id(), signer];
        #[cfg(windows)]
        os::protect(&self.dir, pids);
        // The signer loaded this key and authenticated both live Connections.
        assert!(File::open(self.key_path()).is_ok());
        let children =
            [0, 1].map(|i| os::spawn(&self.dir, i, bindings[i].id.as_uint().unwrap(), pids));
        let mut pipes = endpoints.each_ref().map(|endpoint| endpoint.accept());
        for (index, binding) in bindings.iter().enumerate() {
            let id = binding.id.as_uint().unwrap();

            let pipe = &mut pipes[index];
            let mut op = [0];
            pipe.read_exact(&mut op).unwrap();
            assert_eq!(op, [1]);
            assert_eq!(
                binding.principal(authority),
                super::Value::Text(ACCOUNT.into())
            );
            pipe.write_all(&id.to_be_bytes()).unwrap();
            pipe.write_all(&os::pid(&children[1 - index]).to_be_bytes())
                .unwrap();
        }
        // Both siblings and their open channels stay live through both OS checks.
        for pipe in &mut pipes {
            let mut done = [0];
            pipe.read_exact(&mut done).unwrap();
            assert_eq!(done, [2]);
        }
        for pipe in &mut pipes {
            pipe.write_all(&[3]).unwrap();
        }
        for child in children {
            os::wait(child);
        }
        println!(
            "RJ001 OS isolation: workers A and B reached their assigned live registrations; foreign endpoint, transport-authority IPC, signer key and service-process checks denied"
        );
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // Only these fixed names in the directory created exclusively above.
        for name in ["a", "b", "authority", "server.key"] {
            if let Err(e) = fs::remove_file(self.dir.join(name)) {
                assert_eq!(e.kind(), io::ErrorKind::NotFound);
            }
        }
        fs::remove_dir(&self.dir).unwrap();
    }
}

pub(super) fn worker() {
    let mut args = std::env::args().skip(2);
    let dir = PathBuf::from(args.next().unwrap());
    let index: usize = args.next().unwrap().parse().unwrap();
    let id: u64 = args.next().unwrap().parse().unwrap();
    os::check_identity(index);
    let [own, foreign] = if index == 0 { ["a", "b"] } else { ["b", "a"] };
    let mut pipe = os::connect(&dir, own).unwrap();
    pipe.write_all(&[1]).unwrap();
    let mut actual = [0; 8];
    pipe.read_exact(&mut actual).unwrap();
    assert_eq!(u64::from_be_bytes(actual), id);
    denied(os::connect(&dir, foreign), "foreign Connection");
    denied(os::connect(&dir, "authority"), "authority IPC");
    denied(File::open(dir.join("server.key")), "signer key");
    #[cfg(windows)]
    os::check_dacl(&dir, foreign);
    let mut sibling = [0; 4];
    pipe.read_exact(&mut sibling).unwrap();
    os::check_process(u32::from_be_bytes(sibling));
    for pid in args {
        os::check_process(pid.parse().unwrap());
    }
    pipe.write_all(&[2]).unwrap();
    let mut finish = [0];
    pipe.read_exact(&mut finish).unwrap();
    assert_eq!(finish, [3]);
}

fn denied<T>(attempt: io::Result<T>, resource: &str) {
    match attempt {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => (),
        Err(e) => panic!("{resource}: expected access denial, got {e}"),
        Ok(_) => panic!("{resource}: isolated worker obtained access"),
    }
}
