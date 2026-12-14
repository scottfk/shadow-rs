//! `lib/getdef.c`: `/etc/login.defs`, loaded on first use.
//!
//! Built as hydra's shadow is (`USE_PAM`, `USE_BCRYPT`, `USE_YESCRYPT`, no TCB, no
//! libeconf): the PAM-only keys are known but not stored, so setting them does
//! nothing and says nothing.

use std::cell::RefCell;
use std::mem::ManuallyDrop;

use crate::libshadow::atoi;
use crate::libshadow::defines::LOG_CRIT;
use crate::libshadow::shadowlog::{self, log};
use crate::libshadow::strtok::{c_str, stprspn, stpspn};
use crate::msg;
use crate::sys;

/// `def_table`, in upstream's order.
const DEF_TABLE: &[&str] = &[
    "CHFN_RESTRICT",
    "CONSOLE_GROUPS",
    "CONSOLE",
    "CREATE_HOME",
    "DEFAULT_HOME",
    "ENCRYPT_METHOD",
    "ENV_PATH",
    "ENV_SUPATH",
    "ERASECHAR",
    "FAIL_DELAY",
    "FAKE_SHELL",
    "GID_MAX",
    "GID_MIN",
    "HOME_MODE",
    "HUSHLOGIN_FILE",
    "KILLCHAR",
    "LASTLOG_UID_MAX",
    "LOGIN_RETRIES",
    "LOGIN_TIMEOUT",
    "LOG_OK_LOGINS",
    "LOG_UNKFAIL_ENAB",
    "MAIL_DIR",
    "MAIL_FILE",
    "MAX_MEMBERS_PER_GROUP",
    "NONEXISTENT",
    "PASS_MAX_DAYS",
    "PASS_MIN_DAYS",
    "PASS_WARN_AGE",
    "SHA_CRYPT_MAX_ROUNDS",
    "SHA_CRYPT_MIN_ROUNDS",
    "BCRYPT_MAX_ROUNDS",
    "BCRYPT_MIN_ROUNDS",
    "YESCRYPT_COST_FACTOR",
    "SUB_GID_COUNT",
    "SUB_GID_MAX",
    "SUB_GID_MIN",
    "SUB_GID_DETERMINISTIC",
    "SUB_GID_STORE_BY_UID",
    "SUB_UID_COUNT",
    "SUB_UID_MAX",
    "SUB_UID_MIN",
    "SUB_UID_DETERMINISTIC",
    "SUB_UID_STORE_BY_UID",
    "SULOG_FILE",
    "SU_NAME",
    "SYS_GID_MAX",
    "SYS_GID_MIN",
    "SYS_UID_MAX",
    "SYS_UID_MIN",
    "TTYGROUP",
    "TTYPERM",
    "TTYTYPE_FILE",
    "UID_MAX",
    "UID_MIN",
    "UMASK",
    "UNSAFE_SUB_GID_DETERMINISTIC_WRAP",
    "UNSAFE_SUB_UID_DETERMINISTIC_WRAP",
    "USERDEL_CMD",
    "USERGROUPS_ENAB",
    "SYSLOG_SG_ENAB",
    "SYSLOG_SU_ENAB",
    "FORCE_SHADOW",
    "GRANT_AUX_GROUP_SUBIDS",
    "PREVENT_NO_AUTH",
];

/// `knowndef_table`: `PAMDEFS` (with `USE_PAM`) and `FOREIGNDEFS`.
const KNOWNDEF_TABLE: &[&str] = &[
    "CHFN_AUTH",
    "CHSH_AUTH",
    "ENV_HZ",
    "ENVIRON_FILE",
    "ENV_TZ",
    "FAILLOG_ENAB",
    "FTMP_FILE",
    "HMAC_CRYPTO_ALGO",
    "ISSUE_FILE",
    "LASTLOG_ENAB",
    "LOGIN_STRING",
    "MAIL_CHECK_ENAB",
    "MOTD_FILE",
    "NOLOGINS_FILE",
    "OBSCURE_CHECKS_ENAB",
    "PASS_ALWAYS_WARN",
    "PASS_CHANGE_TRIES",
    "PASS_MIN_LEN",
    "PORTTIME_CHECKS_ENAB",
    "QUOTAS_ENAB",
    "SU_WHEEL_ONLY",
    "ULIMIT",
    "ALWAYS_SET_PATH",
    "ENV_ROOTPATH",
    "LOGIN_ENV_SAFELIST",
    "LOGIN_KEEP_USERNAME",
    "LOGIN_PLAIN_PROMPT",
    "LOGIN_SHELL_FALLBACK",
    "MOTD_FIRSTONLY",
];

#[derive(Debug)]
struct Defs {
    fname: Vec<u8>,
    loaded: bool,
    values: Vec<Option<Vec<u8>>>,
}

thread_local! {
    // ManuallyDrop: no destructor for exit() to run, as for C's globals (see sys::exit).
    static DEFS: ManuallyDrop<RefCell<Defs>> = ManuallyDrop::new(RefCell::new(Defs {
        fname: b"/etc/login.defs".to_vec(),
        loaded: false,
        values: vec![None; DEF_TABLE.len()],
    }));
}

/// `def_find()`: the slot of `name`, or `None` (with the message for an unknown key).
fn def_find(name: &[u8], srcfile: Option<&[u8]>) -> Option<usize> {
    if let Some(i) = DEF_TABLE.iter().position(|d| d.as_bytes() == name) {
        return Some(i);
    }
    if KNOWNDEF_TABLE.iter().any(|d| d.as_bytes() == name) {
        return None;
    }
    log(&msg!("configuration error - unknown item '", name, "' (notify administrator)\n"));
    if let Some(f) = srcfile {
        shadowlog::syslog(LOG_CRIT, &msg!("shadow: unknown configuration item '", name, "' in '", f, "'"));
    }
    None
}

fn ensure_loaded() {
    if !DEFS.with(|d| d.borrow().loaded) {
        def_load();
    }
}

/// The value of `item`, if set.
fn lookup(item: &str) -> Option<Vec<u8>> {
    ensure_loaded();
    let i = def_find(item.as_bytes(), None)?;
    DEFS.with(|d| d.borrow().values[i].clone())
}

/// `getdef_str()`.
pub fn getdef_str(item: &str) -> Option<Vec<u8>> {
    lookup(item)
}

/// `getdef_bool()`: "yes" in any case.
pub fn getdef_bool(item: &str) -> bool {
    lookup(item).is_some_and(|v| v.eq_ignore_ascii_case(b"yes"))
}

fn parse_error(item: &str, value: &[u8]) {
    // QUIRK: no newline at the end of the message.
    log(&msg!("configuration error - cannot parse ", item, " value: '", value, "'"));
}

/// `getdef_num()`: `-1` to `INT_MAX`, octal and hex allowed.
pub fn getdef_num(item: &str, dflt: i32) -> i32 {
    let Some(v) = lookup(item) else { return dflt };
    match atoi::a2si(&v, 0, -1, i32::MAX) {
        Ok(n) => n,
        Err(_) => {
            parse_error(item, &v);
            dflt
        }
    }
}

/// `getdef_unum()`: `0` to `UINT_MAX`.
pub fn getdef_unum(item: &str, dflt: u32) -> u32 {
    let Some(v) = lookup(item) else { return dflt };
    match atoi::a2ui(&v, 0, 0, u32::MAX) {
        Ok(n) => n,
        Err(_) => {
            parse_error(item, &v);
            dflt
        }
    }
}

/// `getdef_long()`: `-1` to `LONG_MAX`.
pub fn getdef_long(item: &str, dflt: i64) -> i64 {
    let Some(v) = lookup(item) else { return dflt };
    match atoi::a2sl(&v, 0, -1, i64::MAX) {
        Ok(n) => n,
        Err(_) => {
            parse_error(item, &v);
            dflt
        }
    }
}

/// `getdef_ulong()`.
pub fn getdef_ulong(item: &str, dflt: u64) -> u64 {
    let Some(v) = lookup(item) else { return dflt };
    match atoi::str2ul(&v) {
        Ok(n) => n,
        Err(_) => {
            parse_error(item, &v);
            dflt
        }
    }
}

/// `putdef_str()`: set `name` (as read from `srcfile`).
pub fn putdef_str(name: &[u8], value: &[u8], srcfile: Option<&[u8]>) -> i32 {
    ensure_loaded();
    let Some(i) = def_find(name, srcfile) else { return -1 };
    DEFS.with(|d| d.borrow_mut().values[i] = Some(value.to_vec()));
    0
}

/// `setdef_config_file()`.
pub fn setdef_config_file(file: &[u8]) {
    DEFS.with(|d| d.borrow_mut().fname = file.to_vec());
}

/// `def_load()`: read the file, 1023 bytes at a time as `fgets()` into a 1024-byte
/// buffer does.
fn def_load() {
    let fname = DEFS.with(|d| {
        let mut d = d.borrow_mut();
        d.loaded = true;
        d.fname.clone()
    });
    let fd = match sys::open(&fname, libc::O_RDONLY, 0) {
        Ok(fd) => fd,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return,
        Err(e) => {
            sys::set_errno(e.raw_os_error().unwrap_or(0));
            shadowlog::sysloge(LOG_CRIT, &msg!("cannot open login definitions ", &fname));
            sys::exit(1);
        }
    };
    let mut reader = ChunkReader::new(fd);
    while let Some(chunk) = reader.fgets(1024) {
        // The buffer as a C string.
        let buf = c_str(&chunk);
        let end = stprspn(buf, b" \t\n");
        let buf = &buf[..end];
        let start = stpspn(buf, b" \t");
        let name_field = &buf[start..];
        if name_field.is_empty() || name_field.starts_with(b"#") {
            continue;
        }
        let Some(sep) = name_field.iter().position(|c| b" \t".contains(c)) else {
            continue;
        };
        let name = &name_field[..sep];
        let s = &name_field[sep + 1..];
        let v0 = stpspn(s, b" \"\t");
        let mut value = s[v0..].to_vec();
        if let Some(q) = value.iter().position(|&c| c == b'"') {
            value.truncate(q);
        }
        putdef_str(name, &value, Some(&fname));
    }
    if reader.error {
        sys::set_errno(reader.errno);
        shadowlog::sysloge(LOG_CRIT, &msg!("cannot read login definitions ", &fname));
        sys::exit(1);
    }
}

/// A `FILE` opened for reading, for `fgets()`.
#[derive(Debug)]
pub struct ChunkReader {
    fd: std::os::fd::OwnedFd,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    pub error: bool,
    pub errno: i32,
}

impl ChunkReader {
    pub fn new(fd: std::os::fd::OwnedFd) -> ChunkReader {
        ChunkReader { fd, buf: Vec::new(), pos: 0, eof: false, error: false, errno: 0 }
    }

    /// The descriptor back, for what comes after the reading (commonio keeps the file
    /// open, as C keeps its `FILE`).
    pub fn into_fd(self) -> std::os::fd::OwnedFd {
        self.fd
    }

    fn fill(&mut self) -> bool {
        use std::os::fd::AsRawFd;
        if self.eof || self.error {
            return false;
        }
        let mut b = vec![0u8; 4096];
        loop {
            match sys::read(self.fd.as_raw_fd(), &mut b) {
                Ok(0) => {
                    self.eof = true;
                    return false;
                }
                Ok(n) => {
                    b.truncate(n);
                    self.buf = b;
                    self.pos = 0;
                    return true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.error = true;
                    self.errno = e.raw_os_error().unwrap_or(0);
                    return false;
                }
            }
        }
    }

    /// `fgets(buf, size, fp)`.
    pub fn fgets(&mut self, size: usize) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        while line.len() + 1 < size {
            if self.pos == self.buf.len() && !self.fill() {
                break;
            }
            let c = self.buf[self.pos];
            self.pos += 1;
            line.push(c);
            if c == b'\n' {
                break;
            }
        }
        // fgets() returns NULL on an error even with bytes read.
        if line.is_empty() || self.error { None } else { Some(line) }
    }

    /// `getline(&buf, &n, fp)`: a whole line, through its newline if it has one.
    pub fn getline(&mut self) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            if self.pos == self.buf.len() && !self.fill() {
                break;
            }
            let rest = &self.buf[self.pos..];
            match rest.iter().position(|&c| c == b'\n') {
                Some(p) => {
                    line.extend_from_slice(&rest[..=p]);
                    self.pos += p + 1;
                    return Some(line);
                }
                None => {
                    line.extend_from_slice(rest);
                    self.pos = self.buf.len();
                }
            }
        }
        if line.is_empty() || self.error { None } else { Some(line) }
    }
}
