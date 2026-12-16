//! Differential test harness: run the C program and the port in identical sandboxes,
//! with the same account files, and compare everything observable.
//!
//! # The sandbox
//!
//! Each run gets a fresh directory `T` under `target/difftest/<case>/<impl>`, bound onto
//! `target/difftest/.root` inside the sandbox so both implementations see the same paths
//! (`@T@` in a case stands for it). The sandbox has new user, mount, network, pid and
//! UTS namespaces. Ids are mapped with `newuidmap`/`newgidmap` and the invoking user's
//! subordinate ranges: id 0 is the invoking user and ids 1-65536 the first subordinate
//! ids, so there is a real root, and other users to run the programs as.
//!
//! Inside, a shell runs as pid 1. It mounts `/proc`, and makes `/etc` a tmpfs of links
//! to the host's files, with the account files (`passwd`, `shadow`, `group`,
//! `gshadow`, `subuid`, `subgid`), `login.defs` and `shells` as real files: the
//! fixtures in `tests/fixtures/`, or the case's own. `/dev/log` is a socket the
//! harness reads.
//!
//! The program is copied to `T/x/<prog>` with the case's owner and mode (setuid and
//! setgid copies work: the file system isn't `nosuid`, and the owner is mapped), and run
//! there, as root or through `runas` as another user, with the case's stdin. Unless it
//! runs setuid or setgid (ptrace would drop the privileges), it runs under strace, which
//! records the file operations on the account files.
//!
//! The script forks the same processes in the same order in every run, so the pids (in
//! lock file names) come out the same.
//!
//! The C programs come from `$SHADOW_REFERENCE` (a build tree), by default `../shadow`
//! (tools/build-reference.sh builds it there).

#![allow(dead_code)]

use std::ffi::{CString, c_char, c_int};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn workspace_dir() -> PathBuf {
    manifest_dir().join("../..").canonicalize().unwrap()
}

/// The C reference build tree.
pub fn reference_dir() -> PathBuf {
    std::env::var_os("SHADOW_REFERENCE").map_or_else(|| workspace_dir().join("../shadow"), PathBuf::from)
}

/// A program of the reference's `src/` (`sg` is installed as a link to `newgrp`).
pub fn reference_binary(prog: &str) -> PathBuf {
    let prog = if prog == "sg" { "newgrp" } else { prog };
    let p = reference_dir().join("src").join(prog);
    assert!(p.exists(), "no C reference at {} (run tools/build-reference.sh)", p.display());
    p
}

/// The port's program.
pub fn rust_binary(prog: &str) -> PathBuf {
    let p = match prog {
        "chage" => env!("CARGO_BIN_EXE_chage"),
        "passwd" => env!("CARGO_BIN_EXE_passwd"),
        "chsh" => env!("CARGO_BIN_EXE_chsh"),
        "chfn" => env!("CARGO_BIN_EXE_chfn"),
        // sg is newgrp run under another name.
        "newgrp" | "sg" => env!("CARGO_BIN_EXE_newgrp"),
        "gpasswd" => env!("CARGO_BIN_EXE_gpasswd"),
        "newuidmap" => env!("CARGO_BIN_EXE_newuidmap"),
        "newgidmap" => env!("CARGO_BIN_EXE_newgidmap"),
        p => panic!("unknown program {p}"),
    };
    PathBuf::from(p)
}

/// Build a C helper once into target/difftest/.tools, from `src` (relative to the
/// crate).
fn build_tool(name: &str, src: &str, flags: &[&str]) -> PathBuf {
    let dir = workspace_dir().join("target/difftest/.tools");
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join(name);
    let tmp = dir.join(format!("{name}.{}", std::process::id()));
    let st = Command::new("cc")
        .args(["-O2", "-Wall"])
        .args(flags)
        .arg("-o")
        .arg(&tmp)
        .arg(manifest_dir().join(src))
        .status()
        .expect("cc");
    assert!(st.success(), "building {name} failed");
    std::fs::rename(&tmp, &out).unwrap();
    out
}

/// tests/tools/runas.c.
pub fn runas() -> PathBuf {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BUILT.get_or_init(|| build_tool("runas", "tests/tools/runas.c", &[])).clone()
}

/// tests/tools/ptyrun.c.
pub fn ptyrun() -> PathBuf {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BUILT.get_or_init(|| build_tool("ptyrun", "tests/tools/ptyrun.c", &[])).clone()
}

/// tests/tools/fakerandom.c, the LD_PRELOAD entropy.
pub fn fakerandom() -> PathBuf {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BUILT.get_or_init(|| build_tool("fakerandom.so", "tests/tools/fakerandom.c", &["-shared", "-fPIC"])).clone()
}

/// tests/tools/nsholder.c, a process in a new user namespace.
pub fn nsholder() -> PathBuf {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BUILT.get_or_init(|| build_tool("nsholder", "tests/tools/nsholder.c", &[])).clone()
}

/// Where every run's `T` appears inside its sandbox.
pub fn fixed_root() -> PathBuf {
    let p = workspace_dir().join("target/difftest/.root");
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// A fixture from tests/fixtures.
pub fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(manifest_dir().join("tests/fixtures").join(name)).unwrap()
}

/// The files of `/etc` a case starts from, and their owners and modes.
pub const ETC_FILES: &[(&str, &str, &str)] = &[
    ("passwd", "0:0", "644"),
    ("shadow", "0:42", "640"),
    ("group", "0:0", "644"),
    ("gshadow", "0:42", "640"),
    ("subuid", "0:0", "644"),
    ("subgid", "0:0", "644"),
    ("login.defs", "0:0", "644"),
    ("shells", "0:0", "644"),
];

/// Who runs the program.
#[derive(Debug, Clone)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

/// One test case.
#[derive(Debug, Clone)]
pub struct Case {
    pub name: String,
    pub prog: String,
    pub args: Vec<String>,
    /// `/etc` files that replace the fixtures (`None` removes one).
    pub etc: Vec<(String, Option<Vec<u8>>)>,
    /// Shell lines run before the program starts (as root, in the sandbox).
    pub setup: Vec<String>,
    /// The program's owner and mode (`0:0 755`, `0:0 4755`, `0:42 2755`).
    pub owner: String,
    pub mode: String,
    /// Run as this user (through `runas`), or as root.
    pub user: Option<User>,
    pub stdin: Vec<u8>,
    /// The program's environment (`NAME=value`); `PATH` and `LANG` are set otherwise.
    pub env: Vec<String>,
    /// Files under `T` (relative path, contents), written before the run.
    pub files: Vec<(String, Vec<u8>)>,
    /// Directories (under `/` in the sandbox) whose files are listed and dumped after
    /// the run, besides `/etc`'s account files.
    pub dump: Vec<String>,
    /// Run on a pseudo-terminal driven by this `ptyrun` script (`expect TEXT`,
    /// `send TEXT`, `eof`, `signal NAME`) instead of with `stdin`.
    pub pty: Option<Vec<String>>,
    /// Compare password hashes in the account files as `$HASH` (setuid runs).
    pub mask_hashes: bool,
    /// Shell commands run in the program's subshell just before it (`ulimit -f 1`).
    pub pre: Vec<String>,
    /// Standard descriptors the program starts with closed (0, 1, 2).
    pub closed: Vec<u32>,
    /// Fill `/etc` (a small tmpfs then) so that no more than this many bytes are free.
    pub etc_free: Option<u64>,
    /// Start an `nsholder` as this uid:gid first; `@HOLDER@` in the arguments is its
    /// pid, and what it saw of its namespace afterward is compared.
    pub holder: Option<(u32, u32)>,
}

impl Case {
    pub fn new(name: &str, prog: &str, args: &[&str]) -> Case {
        Case {
            name: name.to_string(),
            prog: prog.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
            etc: Vec::new(),
            setup: Vec::new(),
            owner: "0:0".into(),
            mode: "755".into(),
            user: None,
            stdin: Vec::new(),
            env: Vec::new(),
            files: Vec::new(),
            dump: Vec::new(),
            pty: None,
            mask_hashes: false,
            holder: None,
            pre: Vec::new(),
            closed: Vec::new(),
            etc_free: None,
        }
    }

    /// A shell command run just before the program, in its subshell.
    pub fn pre(mut self, cmd: &str) -> Case {
        self.pre.push(cmd.to_string());
        self
    }

    /// Start the program with this standard descriptor closed.
    pub fn closed(mut self, fd: u32) -> Case {
        self.closed.push(fd);
        self
    }

    /// Leave only about `bytes` free in `/etc`.
    pub fn etc_free(mut self, bytes: u64) -> Case {
        self.etc_free = Some(bytes);
        self
    }

    /// Replace the arguments.
    pub fn args_replace(mut self, args: &[&str]) -> Case {
        self.args = args.iter().map(|s| s.to_string()).collect();
        self
    }

    /// Start a process in a new user namespace as `uid:gid` (`@HOLDER@` is its pid).
    pub fn holder(mut self, uid: u32, gid: u32) -> Case {
        self.holder = Some((uid, gid));
        self
    }

    /// Compare password hashes without their salts (see [`HashCheck`]).
    pub fn mask_hashes(mut self) -> Case {
        self.mask_hashes = true;
        self
    }

    /// Run on a pseudo-terminal, driven by `script`.
    pub fn pty(mut self, script: &[&str]) -> Case {
        self.pty = Some(script.iter().map(|s| s.to_string()).collect());
        self
    }

    /// A PAM service file, `/etc/pam.d/<service>`.
    pub fn pam(self, service: &str, contents: &str) -> Case {
        self.etc(&format!("pam.d/{service}"), contents.as_bytes())
    }

    /// Replace an `/etc` file.
    pub fn etc(mut self, path: &str, contents: &[u8]) -> Case {
        self.etc.push((path.to_string(), Some(contents.to_vec())));
        self
    }

    /// Remove an `/etc` file.
    pub fn no_etc(mut self, path: &str) -> Case {
        self.etc.push((path.to_string(), None));
        self
    }

    pub fn setup(mut self, line: &str) -> Case {
        self.setup.push(line.to_string());
        self
    }

    /// Install the program with this owner and mode.
    pub fn installed(mut self, owner: &str, mode: &str) -> Case {
        self.owner = owner.to_string();
        self.mode = mode.to_string();
        self
    }

    /// Run as `uid:gid`, with supplementary groups.
    pub fn user(mut self, uid: u32, gid: u32, groups: &[u32]) -> Case {
        self.user = Some(User { uid, gid, groups: groups.to_vec() });
        self
    }

    pub fn stdin(mut self, s: &[u8]) -> Case {
        self.stdin = s.to_vec();
        self
    }

    pub fn env(mut self, kv: &str) -> Case {
        self.env.push(kv.to_string());
        self
    }

    /// A file at `T/path` (`@T@/path` in the sandbox).
    pub fn file(mut self, path: &str, contents: &[u8]) -> Case {
        self.files.push((path.to_string(), contents.to_vec()));
        self
    }

    /// List and dump this directory's files after the run.
    pub fn dump(mut self, dir: &str) -> Case {
        self.dump.push(dir.to_string());
        self
    }

    fn privileged(&self) -> bool {
        let m = u32::from_str_radix(&self.mode, 8).unwrap_or(0);
        m & 0o6000 != 0
    }
}

/// Everything a run produced, normalized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: String,
    pub stdout: String,
    pub stderr: String,
    pub syslog: Vec<String>,
    /// The account files afterward: owners, modes, contents.
    pub files: String,
    /// The file operations on them (empty for setuid runs).
    pub ops: String,
    /// What the terminal showed, for a run on a pseudo-terminal.
    pub tty: String,
    /// What the `nsholder` process saw of its user namespace.
    pub maps: String,
    /// The account files of `/etc` afterward, by name (not compared: `files` has
    /// them).
    pub etc: std::collections::BTreeMap<String, Vec<u8>>,
}

impl Outcome {
    /// An `/etc` file afterward, as text.
    pub fn etc_text(&self, f: &str) -> String {
        String::from_utf8_lossy(self.etc.get(f).map_or(&b""[..], |v| v.as_slice())).to_string()
    }
}

fn cstr(s: impl AsRef<[u8]>) -> CString {
    CString::new(s.as_ref().to_vec()).unwrap()
}

fn path_c(p: &Path) -> CString {
    cstr(p.to_str().unwrap())
}

/// The invoking user's first subordinate id, from /etc/subuid or /etc/subgid.
fn subordinate(file: &str, name: &str, id: u32) -> u32 {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() == 3 && (f[0] == name || f[0] == id.to_string()) && f[2].parse::<u32>().unwrap_or(0) >= 65536 {
            return f[1].parse().unwrap();
        }
    }
    panic!("no subordinate range of 65536 ids for {name} in {file}: the sandbox needs one");
}

fn pipe() -> (c_int, c_int) {
    let mut fds = [0 as c_int; 2];
    // SAFETY: fds has room for two ints.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    (fds[0], fds[1])
}

/// fork(); the child enters new user, mount, network, pid and UTS namespaces, makes the
/// binds, and forks pid 1 of the new pid namespace, which execs `sh -c script`. The
/// child exits with pid 1's status. Returns the child's pid.
///
/// Both the child and pid 1 have a parent-death signal of SIGKILL, so the sandbox
/// can't outlive the test.
fn spawn_in_sandbox(binds: &[(CString, CString)], script: &str, stdio: [c_int; 3]) -> u32 {
    // SAFETY: getuid/getgid have no preconditions.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let name = std::env::var("USER").unwrap_or_default();
    let subuid = subordinate("/etc/subuid", &name, uid);
    let subgid = subordinate("/etc/subgid", &name, gid);

    let sh = cstr("/bin/sh");
    let argv_s = [cstr("sh"), cstr("-c"), cstr(script)];
    let mut argv: Vec<*const c_char> = argv_s.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    let envp_s = [cstr("PATH=/usr/sbin:/usr/bin:/sbin:/bin"), cstr("LC_ALL=C")];
    let mut envp: Vec<*const c_char> = envp_s.iter().map(|a| a.as_ptr()).collect();
    envp.push(std::ptr::null());
    let (up_r, up_w) = pipe();
    let (go_r, go_w) = pipe();
    let root = cstr("/");
    let host = b"shadowtest";
    // SAFETY: getpid has no preconditions.
    let parent = unsafe { libc::getpid() };

    // SAFETY: between fork and exec the child only makes async-signal-safe system calls
    // on memory prepared above, then execs or _exits.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        // SAFETY: as above.
        unsafe {
            libc::close(go_w);
            libc::close(up_r);
            let flags =
                libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWNET | libc::CLONE_NEWPID | libc::CLONE_NEWUTS;
            if libc::unshare(flags) != 0 {
                libc::_exit(120);
            }
            libc::write(up_w, b"u".as_ptr().cast(), 1);
            let mut b = [0u8; 1];
            if libc::read(go_r, b.as_mut_ptr().cast(), 1) != 1 {
                libc::_exit(121);
            }
            let none = std::ptr::null::<c_char>();
            if libc::mount(none, root.as_ptr(), none, libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) != 0 {
                libc::_exit(122);
            }
            for (src, dst) in binds {
                if libc::mount(src.as_ptr(), dst.as_ptr(), none, libc::MS_BIND | libc::MS_REC, std::ptr::null()) != 0 {
                    libc::_exit(123);
                }
            }
            if libc::setgid(0) != 0 || libc::setuid(0) != 0 {
                libc::_exit(124);
            }
            if libc::sethostname(host.as_ptr().cast(), host.len()) != 0 {
                libc::_exit(130);
            }
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 || libc::getppid() != parent {
                libc::_exit(128);
            }
            let init = libc::fork();
            if init < 0 {
                libc::_exit(125);
            }
            if init == 0 {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    libc::_exit(129);
                }
                // The test runner ignores SIGPIPE, and a raw exec would pass that on
                // to everything in the sandbox (and hide a program that ignores it
                // where C doesn't). Start pid 1 the way a login session would.
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                for (i, fd) in stdio.iter().enumerate() {
                    libc::dup2(*fd, i as c_int);
                }
                libc::execve(sh.as_ptr(), argv.as_ptr(), envp.as_ptr());
                libc::_exit(127);
            }
            libc::close(up_w);
            let mut st: c_int = 0;
            libc::waitpid(init, &mut st, 0);
            libc::_exit(if libc::WIFEXITED(st) { libc::WEXITSTATUS(st) } else { 126 });
        }
    }
    // SAFETY: closing our copies of the child's ends.
    unsafe {
        libc::close(go_r);
        libc::close(up_w);
    }
    let mut b = [0u8; 1];
    // SAFETY: reading one byte into b.
    let n = unsafe { libc::read(up_r, b.as_mut_ptr().cast(), 1) };
    assert_eq!(n, 1, "sandbox child failed before unshare");
    for (tool, host, sub) in [("newuidmap", uid, subuid), ("newgidmap", gid, subgid)] {
        let st = Command::new(tool)
            .arg(pid.to_string())
            .args(["0", &host.to_string(), "1", "1", &sub.to_string(), "65536"])
            .status()
            .unwrap_or_else(|e| panic!("{tool}: {e}"));
        assert!(st.success(), "{tool} failed");
    }
    // SAFETY: writing one byte from a static buffer, then closing.
    unsafe {
        libc::write(go_w, b"g".as_ptr().cast(), 1);
        libc::close(go_w);
        libc::close(up_r);
    }
    pid as u32
}

/// waitpid with a timeout; the status as text.
fn wait(pid: u32, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        let mut st: c_int = 0;
        // SAFETY: st is a valid out-pointer.
        let r = unsafe { libc::waitpid(pid as i32, &mut st, libc::WNOHANG) };
        if r == pid as i32 {
            return if libc::WIFEXITED(st) { format!("exit {}", libc::WEXITSTATUS(st)) } else { "killed".into() };
        }
        if Instant::now() > deadline {
            // SAFETY: killing and reaping our own child; its death takes the pid
            // namespace with it.
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
                libc::waitpid(pid as i32, &mut st, 0);
            }
            return "timeout".into();
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Shell-quote a word.
pub fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The pid-1 script.
fn script(case: &Case, r: &Path) -> String {
    let at_t = |a: &String| a.replace("@T@", r.to_str().unwrap());
    let args: Vec<String> =
        case.args.iter().map(|a| if a == "@HOLDER@" { "\"$HPID\"".to_string() } else { q(&at_t(a)) }).collect();
    let mut env: Vec<String> =
        vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into(), format!("LD_PRELOAD={}/bin/fakerandom.so", r.display())];
    if !case.env.iter().any(|e| e.starts_with("LANG=") || e.starts_with("LC_ALL=")) {
        env.push("LANG=C".into());
    }
    env.extend(case.env.iter().map(at_t));
    let env: Vec<String> = env.iter().map(|e| q(e)).collect();
    let r = r.display();
    let mut s = format!(
        r#"set -u
R={r}
mount -t proc proc /proc || exit 90
mount -t tmpfs -o mode=755 tmpfs /run || exit 91
# /etc: links to the host's files, then the case's own.
mkdir -p "$R/hostetc" && mount --bind /etc "$R/hostetc" || exit 93
mount -t tmpfs -o mode=755 tmpfs /etc || exit 94
for f in "$R"/hostetc/* "$R"/hostetc/.[!.]*; do
  [ -e "$f" ] || [ -L "$f" ] || continue
  if [ -L "$f" ]; then cp -P "$f" /etc/; else ln -s "$f" /etc/; fi
done
# The host's account files go, with their backups and locks: links to the host's
# root-owned backups would stand in for the case's own.
for f in passwd shadow group gshadow subuid subgid; do rm -f "/etc/$f" "/etc/$f-" "/etc/$f.lock"; done
for f in login.defs shells .pwd.lock; do rm -f "/etc/$f"; done
(cd "$R/etc" && for f in *; do [ -f "$f" ] || continue; rm -f "/etc/$f" && cp "$f" "/etc/$f" && touch -d @1795608000 "/etc/$f" || exit 95; done) || exit 95
# A directory of the case's (pam.d) replaces the link with a copy of the host's.
(cd "$R/etc" && for d in *; do [ -d "$d" ] || continue
  rm -f "/etc/$d"; mkdir -p "/etc/$d"; [ -d "$R/hostetc/$d" ] && cp -a "$R/hostetc/$d/." "/etc/$d/"
  cp -r "$d/." "/etc/$d/"; done) || exit 98
"#
    );
    for (f, owner, mode) in ETC_FILES {
        s.push_str(&format!("[ -e /etc/{f} ] && chown {owner} /etc/{f} && chmod {mode} /etc/{f}\n"));
    }
    s.push_str(&format!(
        "mkdir -p \"$R/x\" && cp \"$R/bin/{p}\" \"$R/x/{p}\" && chown {o} \"$R/x/{p}\" && chmod {m} \"$R/x/{p}\" || exit 96\n",
        p = case.prog,
        o = case.owner,
        m = case.mode
    ));
    // Every setup command has to work: one that fails silently would leave both
    // implementations to agree on a case that isn't the one described.
    for l in &case.setup {
        s.push_str("{\n");
        s.push_str(&at_t(l));
        s.push_str("\n} || exit 97\n");
    }
    if let Some((u, g)) = case.holder {
        s.push_str(&format!(
            r#"mkdir -p "$R/out/hold" && chmod 1777 "$R/out/hold"
"$R/bin/runas" {u} {g} - "$R/bin/nsholder" "$R/out/hold" &
HOLDER=$!
i=0; while [ ! -e "$R/out/hold/pid" ] && [ $i -lt 500 ]; do sleep 0.01; i=$((i+1)); done
HPID=$(cat "$R/out/hold/pid") || exit 99
"#
        ));
    }
    if let Some(free) = case.etc_free {
        // Fill /etc: a filler file that takes all but `free` bytes (tmpfs allocates
        // in pages).
        s.push_str(&format!(
            "avail=$(df -B1 --output=avail /etc | tail -1); fill=$((avail - {free})); [ $fill -gt 0 ] && head -c $fill /dev/zero >/etc/zz-filler 2>/dev/null; true\n"
        ));
    }
    // Limits set for the program would apply to strace's own log too.
    let trace = !case.privileged() && case.pre.is_empty();
    let mut cmd = String::new();
    if trace {
        cmd.push_str("strace -f -qq -y -s 4096 -e trace=write,open,openat,link,linkat,unlink,unlinkat,rename,renameat,renameat2,fchmod,fchown,chmod,chown,utime,utimes,utimensat,mkdir -o \"$R/out/strace\" ");
    }
    if let Some(u) = &case.user {
        let groups = if u.groups.is_empty() {
            "-".to_string()
        } else {
            u.groups.iter().map(|g| g.to_string()).collect::<Vec<_>>().join(",")
        };
        cmd.push_str(&format!("\"$R/bin/runas\" {} {} {} ", u.uid, u.gid, groups));
    }
    if case.pty.is_some() {
        cmd = format!("\"$R/bin/ptyrun\" \"$R/pty.script\" \"$R/out/tty\" /usr/bin/env -i {} {}", env.join(" "), cmd);
    } else {
        cmd = format!("env -i {} {}", env.join(" "), cmd);
    }
    let pre: String = case.pre.iter().map(|p| format!("{p}; ")).collect();
    let closed: String = case.closed.iter().map(|f| format!(" {f}>&-")).collect();
    s.push_str(&format!(
        r#"(cd / && {pre}{cmd}"$R/x/{prog}" {args}{closed}) <"$R/stdin" >"$R/out/stdout" 2>"$R/out/stderr"
echo "exit $?" >"$R/out/status"
[ -n "${{HOLDER:-}}" ] && kill -USR1 "$HPID" && wait "$HOLDER"
"#,
        prog = case.prog,
        args = args.join(" "),
    ));
    // Record the account files.
    let mut dirs = vec!["/etc".to_string()];
    dirs.extend(case.dump.iter().map(at_t));
    s.push_str("(n=0; mkdir -p \"$R/out/dump\"\n");
    for d in &dirs {
        s.push_str(&format!(
            r#"cd {d} 2>/dev/null && for f in passwd* shadow* group* gshadow* subuid* subgid* .pwd.lock; do
  [ -e "$f" ] || [ -L "$f" ] || continue
  n=$((n+1))
  echo "$n {d}/$f $(stat -c '%A %u:%g %h' "$f")"
  [ -f "$f" ] && [ ! -L "$f" ] && cp "$f" "$R/out/dump/$n"
done
"#,
            d = d
        ));
    }
    s.push_str(") >\"$R/out/files\" 2>&1\n");
    s.push_str("mkdir -p \"$R/out/etc\" && for f in passwd shadow group gshadow subuid subgid; do [ -f /etc/$f ] && cp /etc/$f \"$R/out/etc/\"; done\n");
    s.push_str(
        r#"chown -R 0:0 "$R/out" 2>/dev/null
chmod -R u+rwX "$R/out" 2>/dev/null
exit 0
"#,
    );
    s
}

/// Remove a previous run's directory. Files a sandbox left owned by its other users
/// are given back first, from a sandbox.
fn clean(t: &Path) {
    if !t.exists() || std::fs::remove_dir_all(t).is_ok() {
        return;
    }
    let null = std::fs::File::open("/dev/null").unwrap();
    use std::os::fd::AsRawFd;
    let fd = null.as_raw_fd();
    let script = format!("chown -R 0:0 {p} && chmod -R u+rwX {p}", p = q(t.to_str().unwrap()));
    let pid = spawn_in_sandbox(&[], &script, [fd, fd, fd]);
    wait(pid, Duration::from_secs(30));
    std::fs::remove_dir_all(t).unwrap_or_else(|e| panic!("can't clean {}: {e}", t.display()));
}

/// A syslog datagram, normalized: `<pri>` kept, the time stamp dropped, `[pid]` replaced.
fn render_syslog(msg: &[u8]) -> String {
    let s = String::from_utf8_lossy(msg).to_string();
    let Some(end) = s.find('>') else { return s };
    let (pri, rest) = s.split_at(end + 1);
    // "Mmm dd hh:mm:ss " is 16 bytes.
    let rest = rest.get(16..).unwrap_or(rest);
    let rest = match (rest.find('['), rest.find("]: ")) {
        (Some(a), Some(b)) if a < b => format!("{}[@PID@]{}", &rest[..a], &rest[b + 1..]),
        _ => rest.to_string(),
    };
    format!("{pri}{rest}")
}

fn read(t: &Path, f: &str) -> String {
    String::from_utf8_lossy(&std::fs::read(t.join(f)).unwrap_or_default()).to_string()
}

/// Write `files` under `dir`.
fn write_files(dir: &Path, files: &[(String, Vec<u8>)]) {
    std::fs::create_dir_all(dir).unwrap();
    for (p, c) in files {
        let f = dir.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, c).unwrap();
    }
}

/// The account files: a header per file (path, mode, owner, links) and its contents,
/// a line at a time, escaped. With `hashes`, password hashes are rendered by
/// [`HashCheck`]: a setuid run doesn't get the fixed entropy, so its salts differ.
fn render_files(t: &Path, hashes: Option<&HashCheck>) -> String {
    let list = read(t, "out/files");
    let mut out = String::new();
    for l in list.lines() {
        let (n, rest) = l.split_once(' ').unwrap_or(("", l));
        out.push_str("== ");
        out.push_str(rest);
        out.push('\n');
        if let Ok(b) = std::fs::read(t.join("out/dump").join(n)) {
            for line in b.split_inclusive(|&c| c == b'\n') {
                let mut s = line.escape_ascii().to_string();
                if let Some(h) = hashes {
                    s = h.render(&s);
                }
                out.push_str("   ");
                out.push_str(&s);
                out.push('\n');
            }
        }
    }
    out
}

/// The fixtures' passwords (tests/fixtures/README).
const FIXTURE_PASSWORDS: &[&str] = &["root-pw1", "alice-pw1", "bob-pw1", "dave-pw1"];

/// How hashes compare when their salts can't (`Case::mask_hashes`): a hash that was
/// in the case's input files stays as it is, so rewriting an entry shows; a new one
/// is shown as its method and parameters with the salt and digest as their lengths
/// (`$6$S16$D86`), and the password it's a hash of, found among the fixtures' and
/// every line the case types (`?` for none).
pub struct HashCheck {
    known: std::collections::HashSet<String>,
    passwords: Vec<Vec<u8>>,
}

impl HashCheck {
    fn new(case: &Case, t: &Path) -> HashCheck {
        let mut inputs: Vec<Vec<u8>> = case.files.iter().map(|(_, c)| c.clone()).collect();
        if let Ok(d) = std::fs::read_dir(t.join("etc")) {
            inputs.extend(d.flatten().filter_map(|e| std::fs::read(e.path()).ok()));
        }
        let known = inputs.iter().flat_map(|b| hashes_in(&String::from_utf8_lossy(b))).collect();
        let mut passwords: Vec<Vec<u8>> = FIXTURE_PASSWORDS.iter().map(|p| p.as_bytes().to_vec()).collect();
        let mut typed = case.stdin.clone();
        for l in case.pty.iter().flatten() {
            if let Some(t) = l.strip_prefix("send ") {
                typed.extend(pty_unescape(t));
                typed.push(b'\n');
            }
        }
        for p in typed.split(|&c| c == b'\n' || c == b'\r') {
            if !p.is_empty() && !passwords.iter().any(|q| q == p) {
                passwords.push(p.to_vec());
            }
        }
        HashCheck { known, passwords }
    }

    /// `s` (a line, escaped) with its hashes rendered.
    fn render(&self, s: &str) -> String {
        let mut out = String::new();
        let mut rest = s;
        while let Some((i, len)) = next_hash(rest) {
            let h = &rest[i..i + len];
            out.push_str(&rest[..i]);
            if self.known.contains(h) {
                out.push_str(h);
            } else {
                let pw = self.passwords.iter().find(|p| crypt_verifies(p, h));
                let pw = pw.map_or("?".to_string(), |p| format!("{:?}", p.escape_ascii().to_string()));
                out.push_str(&format!("[hash {} of {pw}]", hash_shape(h)));
            }
            rest = &rest[i + len..];
        }
        out.push_str(rest);
        out
    }
}

/// Where the next hash (`$1$`, `$2b$`, `$5$`, `$6$`, `$y$`, up to the first byte no
/// hash has) is in `s`, and its length.
fn next_hash(s: &str) -> Option<(usize, usize)> {
    let mut from = 0;
    while let Some(k) = s[from..].find('$') {
        let i = from + k;
        let tail = &s[i..];
        if ["$1$", "$2b$", "$5$", "$6$", "$y$"].iter().any(|p| tail.starts_with(p)) {
            let len = tail.find(|c: char| !(c.is_ascii_alphanumeric() || "./$=,".contains(c))).unwrap_or(tail.len());
            return Some((i, len));
        }
        from = i + 1;
    }
    None
}

fn hashes_in(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some((i, len)) = next_hash(rest) {
        out.push(rest[i..i + len].to_string());
        rest = &rest[i + len..];
    }
    out
}

/// A hash's method and parameters, its salt and digest replaced by their lengths:
/// `$6$rounds=9000$S16$D86`, `$2b$10$S22D31`.
fn hash_shape(h: &str) -> String {
    let parts: Vec<&str> = h.split('$').collect();
    let n = parts.len();
    if parts.get(1) == Some(&"2b") && n == 4 {
        let sd = parts[3].len();
        return format!("$2b${}$S{}D{}", parts[2], sd.min(22), sd.saturating_sub(22));
    }
    if n < 4 {
        return format!("${}$D{}", parts.get(1).unwrap_or(&""), parts[n - 1].len());
    }
    let mut out = parts[..n - 2].join("$");
    out.push_str(&format!("$S{}$D{}", parts[n - 2].len(), parts[n - 1].len()));
    out
}

#[link(name = "crypt")]
unsafe extern "C" {
    fn crypt_ra(
        phrase: *const c_char,
        setting: *const c_char,
        data: *mut *mut libc::c_void,
        size: *mut c_int,
    ) -> *mut c_char;
}

/// Whether `hash` is a hash of `password` (libxcrypt's `crypt_ra()`, which is safe
/// to call from the test threads at once).
fn crypt_verifies(password: &[u8], hash: &str) -> bool {
    let (Ok(p), Ok(h)) = (CString::new(password), CString::new(hash)) else { return false };
    let mut data = std::ptr::null_mut();
    let mut size: c_int = 0;
    // SAFETY: p and h are C strings; crypt_ra() allocates its work area into data
    // (freed here, once) and returns a string in it, read before the free.
    unsafe {
        let r = crypt_ra(p.as_ptr(), h.as_ptr(), &mut data, &mut size);
        let ok = !r.is_null() && std::ffi::CStr::from_ptr(r).to_bytes() == hash.as_bytes();
        libc::free(data);
        ok
    }
}

/// ptyrun's `send` escapes: `\n`, `\r`, `\t`, `\xHH`, and `\` before anything else.
fn pty_unescape(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            i += 1;
            match b[i] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'x' => {
                    let hex = s.get(i + 1..(i + 3).min(b.len())).unwrap_or("");
                    out.push(u8::from_str_radix(hex, 16).unwrap_or(0));
                    i += 2;
                }
                c => out.push(c),
            }
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// `strace -f`'s log as one call per line, without the pids. A call another process
/// interrupted (`<unfinished ...>`, then `<... NAME resumed>`) is joined back up,
/// where it started. Each process's calls are listed together, the processes in the
/// order they first appear: the order between processes is the scheduler's, so it
/// can't be compared.
fn strace_calls(log: &str) -> Vec<String> {
    let mut order: Vec<&str> = Vec::new();
    let mut calls: std::collections::HashMap<&str, Vec<String>> = std::collections::HashMap::new();
    let mut unfinished: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for l in log.lines() {
        // "PID syscall(...)"; a line without a pid goes with the others without one.
        let (pid, rest) = match l.split_once(' ') {
            Some((p, r)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (p, r),
            _ => ("", l),
        };
        let list = calls.entry(pid).or_insert_with(|| {
            order.push(pid);
            Vec::new()
        });
        if let Some(head) = rest.strip_suffix(" <unfinished ...>") {
            unfinished.insert(pid, list.len());
            list.push(head.to_string());
        } else if let Some(r) = rest.trim_start().strip_prefix("<... ")
            && let Some(i) = r.find(" resumed>")
            && let Some(k) = unfinished.remove(pid)
        {
            list[k].push_str(&r[i + " resumed>".len()..]);
        } else {
            list.push(rest.to_string());
        }
    }
    order.iter().flat_map(|p| calls.remove(p).unwrap_or_default()).map(|l| unpad(&l)).collect()
}

/// strace pads short calls so their results line up (`unlink(...)      = 0`), and a
/// joined call has the padding of its `resumed` half: one space before the `=`.
fn unpad(l: &str) -> String {
    let mut i = l.len();
    while let Some(j) = l[..i].rfind(')') {
        let after = &l[j + 1..];
        if after.starts_with(' ') && after.trim_start().starts_with("= ") {
            return format!("{} {}", &l[..j + 1], after.trim_start());
        }
        i = j;
    }
    l.to_string()
}

/// The strace log, cut to the operations on the account files, with descriptors and
/// temporary names normalized.
fn render_ops(log: &str, root: &str) -> String {
    let interesting = |l: &str| {
        ["passwd", "shadow", "group", "gshadow", "subuid", "subgid", "login.defs", ".pwd.lock"]
            .iter()
            .any(|f| l.contains(f))
    };
    let mut out = Vec::new();
    for l in strace_calls(log) {
        let mut l = l.replace(root, "@T@");
        // Writes only to a lock file in the making (`<file>.<pid>`): what goes into the
        // account files themselves is in `files`, and C writes them in other chunks.
        if l.trim_start().starts_with("write(") {
            let Some(p) = l.find('>') else { continue };
            let path = &l[..p];
            let tail = path.rsplit('.').next().unwrap_or("");
            if tail.is_empty() || !tail.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
        }
        if l.starts_with("+++") || l.starts_with("---") || !interesting(&l) {
            continue;
        }
        // Flags that only show how the file is opened, not what happens to it.
        for f in ["|O_CLOEXEC", "O_CLOEXEC|", "|O_LARGEFILE"] {
            l = l.replace(f, "");
        }
        // Descriptor numbers, and "AT_FDCWD</cwd>".
        let mut s = String::new();
        let mut rest = l.as_str();
        while let Some(i) = rest.find('<') {
            let head = &rest[..i];
            let digits = head.len() - head.trim_end_matches(|c: char| c.is_ascii_digit()).len();
            s.push_str(&head[..head.len() - digits]);
            if digits > 0 || head.ends_with("AT_FDCWD") {
                s.push_str("fd");
            }
            s.push('<');
            rest = &rest[i + 1..];
        }
        s.push_str(rest);
        let s = s.replace("AT_FDCWDfd<", "fd<");
        out.push(normalize_times(&normalize_tmp(&s)));
    }
    out.join("\n")
}

/// `utimensat()`'s times: the pinned fixture time stays, any other (now) doesn't
/// compare.
fn normalize_times(s: &str) -> String {
    if !s.trim_start().starts_with("utimensat(") && !s.trim_start().starts_with("utime(") {
        return s.to_string();
    }
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        rest = rest[i..].find("*/").map_or("", |j| &rest[i + j + 2..]);
    }
    out.push_str(rest);
    let mut s2 = String::new();
    let mut rest = out.as_str();
    while let Some(i) = rest.find("tv_sec=") {
        s2.push_str(&rest[..i + 7]);
        let tail = &rest[i + 7..];
        let n = tail.chars().take_while(|c| c.is_ascii_digit()).count();
        let v = &tail[..n];
        s2.push_str(if v == "1795608000" { v } else { "NOW" });
        rest = &tail[n..];
    }
    s2.push_str(rest);
    s2
}

/// `pts/<n>` as `pts/N`.
fn normalize_pts(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("pts/") {
        out.push_str(&rest[..i + 4]);
        let tail = &rest[i + 4..];
        let n = tail.chars().take_while(|c| c.is_ascii_digit()).count();
        out.push_str(if n > 0 { "N" } else { "" });
        rest = &tail[n..];
    }
    out.push_str(rest);
    out
}

/// Temporary names, `XXXXXX` filled in by `mkstemp()` (whose randomness is glibc's
/// own): commonio's `.cioXXXXXX` and pam_unix's `.pam.<file>XXXXXX`, as `@@@@@@`.
fn normalize_tmp(s: &str) -> String {
    let mut s = s.to_string();
    for prefix in [".cio", ".pam.shadow", ".pam.passwd", ".pam.group", ".pam.gshadow", ".pam.opasswd"] {
        let mut out = String::new();
        let mut rest = s.as_str();
        while let Some(i) = rest.find(prefix) {
            out.push_str(&rest[..i + prefix.len()]);
            let tail = &rest[i + prefix.len()..];
            let n = tail.chars().take(6).take_while(|c| c.is_ascii_alphanumeric()).count();
            out.push_str(&"@".repeat(n));
            rest = &tail[n..];
        }
        out.push_str(rest);
        s = out;
    }
    s
}

/// pam_passwdqc suggests a random passphrase (from /dev/urandom): `your password:
/// "..."` as `"@@@"`.
fn normalize_suggestion(s: &str) -> String {
    let key = "your password: \"";
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find(key) {
        out.push_str(&rest[..i + key.len()]);
        let tail = &rest[i + key.len()..];
        let end = tail.find('"').unwrap_or(tail.len());
        out.push_str("@@@");
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// Run one implementation of the case's program.
pub fn run(case: &Case, label: &str, bin: &Path) -> Outcome {
    let base = workspace_dir().join("target/difftest").join(&case.name);
    let t = base.join(label);
    clean(&t);
    for d in ["bin", "out", "etc"] {
        std::fs::create_dir_all(t.join(d)).unwrap();
    }
    // Hard links, not copies: a copy is open for writing for a moment, and a parallel
    // test's fork() in that moment makes exec fail with ETXTBSY. The sandbox makes its
    // own copy to set the owner and mode.
    let link = |src: &Path, dst: &str| {
        let src = &src.canonicalize().unwrap();
        let d = t.join(dst);
        if std::fs::hard_link(src, &d).is_err() {
            std::fs::copy(src, &d).unwrap();
        }
    };
    link(bin, &format!("bin/{}", case.prog));
    link(&runas(), "bin/runas");
    link(&ptyrun(), "bin/ptyrun");
    link(&fakerandom(), "bin/fakerandom.so");
    link(&nsholder(), "bin/nsholder");
    if let Some(p) = &case.pty {
        std::fs::write(t.join("pty.script"), p.join("\n") + "\n").unwrap();
    }
    let mut etc: Vec<(String, Vec<u8>)> = ETC_FILES.iter().map(|(f, _, _)| (f.to_string(), fixture(f))).collect();
    for (f, c) in &case.etc {
        etc.retain(|(g, _)| g != f);
        if let Some(c) = c {
            etc.push((f.clone(), c.clone()));
        }
    }
    write_files(&t.join("etc"), &etc);
    write_files(&t, &case.files);
    std::fs::write(t.join("stdin"), &case.stdin).unwrap();
    let root = fixed_root();

    let devlog = t.join("devlog");
    // Bound through the directory's descriptor: a socket path has to fit in sun_path
    // (108 bytes), which a deep checkout and a long case name can outgrow.
    let log = {
        use std::os::fd::AsRawFd;
        let dir = std::fs::File::open(&t).unwrap();
        UnixDatagram::bind(format!("/proc/self/fd/{}/devlog", dir.as_raw_fd())).unwrap()
    };
    log.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut buf = vec![0u8; 65536];
            loop {
                match log.recv(&mut buf) {
                    Ok(n) => got.push(buf[..n].to_vec()),
                    Err(_) if stop.load(std::sync::atomic::Ordering::Relaxed) => break,
                    Err(_) => {}
                }
            }
            got
        })
    };
    let binds = vec![(path_c(&t), path_c(&root)), (path_c(&devlog), cstr("/dev/log"))];

    let err = std::fs::File::create(t.join("out/sandbox")).unwrap();
    let null = std::fs::File::open("/dev/null").unwrap();
    use std::os::fd::AsRawFd;
    let pid = spawn_in_sandbox(&binds, &script(case, &root), [null.as_raw_fd(), err.as_raw_fd(), err.as_raw_fd()]);
    let st = wait(pid, Duration::from_secs(120));
    // Give the reader a moment for the last datagrams.
    std::thread::sleep(Duration::from_millis(30));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let got = reader.join().unwrap();
    assert_eq!(st, "exit 0", "{}/{label}: sandbox {st}:\n{}", case.name, read(&t, "out/sandbox"));

    let root_s = root.to_str().unwrap().to_string();
    // Pseudo-terminal numbers depend on what parallel tests hold.
    let fix = |s: String| normalize_pts(&s.replace(&root_s, "@T@"));
    Outcome {
        status: read(&t, "out/status").trim().to_string(),
        stdout: normalize_suggestion(&fix(read(&t, "out/stdout"))),
        stderr: fix(read(&t, "out/stderr")),
        syslog: got.iter().map(|m| fix(render_syslog(m))).collect(),
        files: normalize_tmp(&fix(render_files(&t, case.mask_hashes.then(|| HashCheck::new(case, &t)).as_ref()))),
        ops: render_ops(&read(&t, "out/strace"), &root_s),
        tty: normalize_suggestion(&fix(read(&t, "out/tty"))),
        maps: read(&t, "out/hold/maps"),
        etc: std::fs::read_dir(t.join("out/etc"))
            .map(|d| {
                d.flatten()
                    .map(|e| (e.file_name().to_string_lossy().to_string(), std::fs::read(e.path()).unwrap_or_default()))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

/// The statuses the harness's own tools exit with when they, not the program, fail:
/// runas and nsholder 120-123, ptyrun 124 (an `expect` timed out, or the program
/// outlived the script by 10 s) and 125 (a script line it doesn't know).
const HARNESS_STATUSES: &[&str] = &["exit 120", "exit 121", "exit 122", "exit 123", "exit 124", "exit 125"];

/// A case whose C run ended in a harness failure tests nothing: both sides fail the
/// same way, whatever the port does. Fail it instead.
fn assert_ran(name: &str, c: &Outcome) {
    assert!(
        !HARNESS_STATUSES.contains(&c.status.as_str()),
        "case {name}: the C run ended with {} (a harness failure, see HARNESS_STATUSES), \
         so the case doesn't test what it describes:\n{c:#?}",
        c.status
    );
}

/// Run both and compare; returns the C outcome.
pub fn check(case: Case) -> Outcome {
    let c = run(&case, "c", &reference_binary(&case.prog));
    let r = run(&case, "r", &rust_binary(&case.prog));
    if std::env::var_os("SHADOW_DIFF_SHOW").is_some() {
        eprintln!("=== {} ===\n{c:#?}", case.name);
    }
    assert_ran(&case.name, &c);
    compare(&case.name, &c, &r);
    c
}

/// Run both where the port fixes a C memory-safety bug on purpose (SECURITY.md):
/// `c_ok` checks C's outcome shows the bug, and the port's outcome must match the
/// expected one given by `expect` (built from C's, with the fields that differ set).
pub fn check_fixed(case: Case, c_ok: impl Fn(&Outcome) -> bool, expect: impl Fn(&Outcome, &Outcome) -> bool) {
    let c = run(&case, "c", &reference_binary(&case.prog));
    let r = run(&case, "r", &rust_binary(&case.prog));
    let brief = |o: &Outcome| {
        format!(
            "status {:?}\nstdout {:?}\nstderr {:?}\nsyslog {:?}\npasswd {:?}\nshadow {:?}",
            o.status,
            o.stdout,
            o.stderr,
            o.syslog,
            o.etc_text("passwd"),
            o.etc_text("shadow")
        )
    };
    assert_ran(&case.name, &c);
    assert!(c_ok(&c), "case {}: C no longer shows the bug the port fixes:\n{}", case.name, brief(&c));
    assert!(
        expect(&c, &r),
        "case {}: the port's outcome isn't the expected one:\nC:\n{}\nRust:\n{}",
        case.name,
        brief(&c),
        brief(&r)
    );
}

fn compare(name: &str, c: &Outcome, r: &Outcome) {
    if (&c.status, &c.stdout, &c.stderr, &c.syslog, &c.files, &c.ops, &c.tty, &c.maps)
        == (&r.status, &r.stdout, &r.stderr, &r.syslog, &r.files, &r.ops, &r.tty, &r.maps)
    {
        return;
    }
    let mut msg = format!("case {name} differs:\n");
    let mut field = |f: &str, a: &str, b: &str| {
        if a == b {
            return;
        }
        msg.push_str(&format!("--- {f}\n"));
        let (al, bl): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
        let first = al.iter().zip(&bl).position(|(x, y)| x != y).unwrap_or(al.len().min(bl.len()));
        for i in first.saturating_sub(2)..(first + 6).min(al.len().max(bl.len())) {
            let (x, y) = (al.get(i).copied().unwrap_or("<none>"), bl.get(i).copied().unwrap_or("<none>"));
            if x == y {
                msg.push_str(&format!("    {x}\n"));
            } else {
                msg.push_str(&format!("  C {x}\n  R {y}\n"));
            }
        }
    };
    field("status", &c.status, &r.status);
    field("stdout", &c.stdout, &r.stdout);
    field("stderr", &c.stderr, &r.stderr);
    field("syslog", &c.syslog.join("\n"), &r.syslog.join("\n"));
    field("files", &c.files, &r.files);
    field("ops", &c.ops, &r.ops);
    field("tty", &c.tty, &r.tty);
    field("maps", &c.maps, &r.maps);
    panic!("{msg}");
}

#[cfg(test)]
mod harness_tests {
    use super::strace_calls;

    /// The log behind a flaky `hostile_dangling_shadow_sg` (#19): an `openat()` split by
    /// another process's line, and the two processes interleaved.
    #[test]
    fn strace_split_calls_are_joined() {
        let split = "7 openat(AT_FDCWD</>, \"/etc/passwd\", O_RDONLY) = 3</etc/passwd>\n\
                     7 openat(AT_FDCWD</>, \"/etc/group\", O_RDONLY <unfinished ...>\n\
                     8 write(1</dev/null>, \"x\", 1)       = 1\n\
                     7 <... openat resumed>)             = 4</etc/group>\n\
                     8 unlink(\"/etc/x\")                  = 0\n\
                     7 openat(AT_FDCWD</>, \"/etc/passwd\", O_RDONLY) = 5</etc/passwd>\n";
        let whole = "8 write(1</dev/null>, \"x\", 1) = 1\n\
                     7 openat(AT_FDCWD</>, \"/etc/passwd\", O_RDONLY) = 3</etc/passwd>\n\
                     7 openat(AT_FDCWD</>, \"/etc/group\", O_RDONLY) = 4</etc/group>\n\
                     7 openat(AT_FDCWD</>, \"/etc/passwd\", O_RDONLY) = 5</etc/passwd>\n\
                     8 unlink(\"/etc/x\") = 0\n";
        let want = vec![
            "openat(AT_FDCWD</>, \"/etc/passwd\", O_RDONLY) = 3</etc/passwd>",
            "openat(AT_FDCWD</>, \"/etc/group\", O_RDONLY) = 4</etc/group>",
            "openat(AT_FDCWD</>, \"/etc/passwd\", O_RDONLY) = 5</etc/passwd>",
            "write(1</dev/null>, \"x\", 1) = 1",
            "unlink(\"/etc/x\") = 0",
        ];
        assert_eq!(strace_calls(split), want);
        // Process 8 shows up first here, so its calls come first; within each process
        // the order is kept.
        let got = strace_calls(whole);
        assert_eq!(got[..2], [want[3], want[4]]);
        assert_eq!(got[2..], want[..3]);
    }
}

#[cfg(test)]
mod hash_check_tests {
    use super::*;

    #[test]
    fn hashes_render_by_shape_and_password() {
        // A hash of dave-pw1 the fixtures don't have (another salt).
        let crypt = |pw: &str, setting: &str| {
            let (p, s) = (CString::new(pw).unwrap(), CString::new(setting).unwrap());
            let (mut data, mut size) = (std::ptr::null_mut(), 0);
            // SAFETY: as in crypt_verifies().
            unsafe {
                let r = crypt_ra(p.as_ptr(), s.as_ptr(), &mut data, &mut size);
                let h = std::ffi::CStr::from_ptr(r).to_str().unwrap().to_string();
                libc::free(data);
                h
            }
        };
        let new = crypt("dave-pw1", "$6$othersaltothersa");
        let wrong = crypt("dave-pw2", "$6$othersaltothersa");
        let fixture = hashes_in(&String::from_utf8(fixture("shadow")).unwrap());
        let hc = HashCheck {
            known: fixture.iter().cloned().collect(),
            passwords: FIXTURE_PASSWORDS.iter().map(|p| p.as_bytes().to_vec()).collect(),
        };
        // Known: as it is.
        let root = format!("root:{}:20000:0:99999:7:::\\n", fixture[0]);
        assert_eq!(hc.render(&root), root);
        // New: its shape and password, whatever the salt.
        assert_eq!(hc.render(&format!("dave:{new}:1:::")), "dave:[hash $6$S16$D86 of \"dave-pw1\"]:1:::");
        assert_eq!(hc.render(&format!("dave:!{wrong}:1:::")), "dave:![hash $6$S16$D86 of ?]:1:::");
        assert_eq!(hash_shape("$5$rounds=9000$abcd$efgh"), "$5$rounds=9000$S4$D4");
        assert_eq!(hash_shape("$y$j9T$saltsalt$digest"), "$y$j9T$S8$D6");
        assert_eq!(hash_shape(&format!("$2b$10${}", "a".repeat(53))), "$2b$10$S22D31");
        assert_eq!(pty_unescape(r"a\\b\x41\n"), b"a\\bA\n");
    }
}
