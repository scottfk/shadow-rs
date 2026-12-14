//! `lib/prefix_flag.c`: `--prefix`/`-P`, and the lookups that read the files under the
//! prefix (with glibc's `fget*ent()`) instead of asking NSS.

use std::cell::RefCell;
use std::mem::ManuallyDrop;

use crate::glibc::{self, Passwd, Spwd};
use crate::libshadow::defines::{
    E_BAD_ARG, GROUP_FILE, PASSWD_FILE, SGROUP_FILE, SHADOW_FILE, SUBGID_FILE, SUBUID_FILE,
};
use crate::libshadow::shadowlog::{fprinte, log, log_get_progname};
use crate::libshadow::{getdef, groupio, pwio, sgroupio, shadowio, subordinateio};
use crate::msg;
use crate::sys;

#[derive(Debug, Default)]
struct Prefix {
    passwd_db_file: Option<Vec<u8>>,
    spw_db_file: Option<Vec<u8>>,
    group_db_file: Option<Vec<u8>>,
    /// `fp_pwent`: what's left of the file `prefix_setpwent()` opened.
    pwent: Option<std::vec::IntoIter<Passwd>>,
}

thread_local! {
    // ManuallyDrop: no destructor for exit() to run, as for C's globals (see sys::exit).
    static PREFIX: ManuallyDrop<RefCell<Prefix>> = ManuallyDrop::new(RefCell::new(Prefix::default()));
}

/// `xaprintf("%s/%s", prefix, file)`.
fn join(prefix: &[u8], file: &[u8]) -> Vec<u8> {
    msg!(prefix, "/", file)
}

/// `process_prefix_flag()`: the prefix, or "" when there is none (or it's `/`).
pub fn process_prefix_flag(short_opt: &str, argv: &[Vec<u8>]) -> Vec<u8> {
    let mut prefix: Option<Vec<u8>> = None;
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        let val = a.strip_prefix(b"--prefix=");
        if a == b"--prefix" || val.is_some() || a == short_opt.as_bytes() {
            if prefix.is_some() {
                log(&msg!(log_get_progname(), ": multiple --prefix options\n"));
                sys::exit(E_BAD_ARG);
            }
            if let Some(v) = val {
                prefix = Some(v.to_vec());
            } else if i + 1 == argv.len() {
                log(&msg!(log_get_progname(), ": option '", a, "' requires an argument\n"));
                sys::exit(E_BAD_ARG);
            } else {
                i += 1;
                prefix = Some(argv[i].clone());
            }
        }
        i += 1;
    }
    let Some(prefix) = prefix else { return Vec::new() };
    if sys::setregid(sys::getgid(), sys::getgid()).is_err() || sys::setreuid(sys::getuid(), sys::getuid()).is_err() {
        fprinte(&msg!(log_get_progname(), ": failed to drop privileges"));
        sys::exit(1);
    }
    if prefix.is_empty() || prefix == b"/" {
        return Vec::new();
    }
    if prefix[0] != b'/' {
        log(&msg!(log_get_progname(), ": prefix must be an absolute path\n"));
        sys::exit(E_BAD_ARG);
    }
    let passwd = join(&prefix, PASSWD_FILE);
    pwio::pw_setdbname(&passwd);
    let group = join(&prefix, GROUP_FILE);
    groupio::gr_setdbname(&group);
    sgroupio::sgr_setdbname(&join(&prefix, SGROUP_FILE));
    let shadow = join(&prefix, SHADOW_FILE);
    shadowio::spw_setdbname(&shadow);
    subordinateio::sub_uid_setdbname(&join(&prefix, SUBUID_FILE));
    subordinateio::sub_gid_setdbname(&join(&prefix, SUBGID_FILE));
    getdef::setdef_config_file(&join(&prefix, b"/etc/login.defs"));
    PREFIX.with(|p| {
        let mut p = p.borrow_mut();
        p.passwd_db_file = Some(passwd);
        p.group_db_file = Some(group);
        p.spw_db_file = Some(shadow);
    });
    prefix
}

/// The prefixed file, read whole (`fopen()` failing is `None`).
fn read_prefixed(which: impl Fn(&Prefix) -> Option<Vec<u8>>) -> Option<Option<Vec<u8>>> {
    let f = PREFIX.with(|p| which(&p.borrow()))?;
    Some(std::fs::read(std::ffi::OsStr::from_encoded_bytes_checked(&f)).ok())
}

trait FromEncoded {
    fn from_encoded_bytes_checked(b: &[u8]) -> &std::ffi::OsStr;
}

impl FromEncoded for std::ffi::OsStr {
    fn from_encoded_bytes_checked(b: &[u8]) -> &std::ffi::OsStr {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(crate::libshadow::strtok::c_str(b))
    }
}

/// `prefix_getpwnam()` (and `xprefix_getpwnam()`, which only copies the result).
pub fn prefix_getpwnam(name: &[u8]) -> Option<Passwd> {
    match read_prefixed(|p| p.passwd_db_file.clone()) {
        Some(content) => glibc::fgetpwents(&content?).find(|p| p.name == name),
        None => crate::libshadow::xget::xgetpwnam(name),
    }
}

/// `prefix_getpwuid()`.
pub fn prefix_getpwuid(uid: u32) -> Option<Passwd> {
    match read_prefixed(|p| p.passwd_db_file.clone()) {
        Some(content) => glibc::fgetpwents(&content?).find(|p| p.uid == uid),
        None => crate::libshadow::xget::xgetpwuid(uid),
    }
}

/// `prefix_getspnam()`: `Err(errno)` when there's no entry (NSS's errno says why).
pub fn prefix_getspnam(name: &[u8]) -> Result<Spwd, i32> {
    match read_prefixed(|p| p.spw_db_file.clone()) {
        Some(content) => {
            let Some(content) = content else { return Err(sys::errno()) };
            glibc::fgetspents(&content).find(|s| s.namp == name).ok_or(0)
        }
        None => sys::getspnam(name).map(|s| Spwd {
            namp: s.namp,
            pwdp: s.pwdp,
            lstchg: s.lstchg,
            min: s.min,
            max: s.max,
            warn: s.warn,
            inact: s.inact,
            expire: s.expire,
            flag: s.flag,
        }),
    }
}

/// `prefix_setpwent()`.
pub fn prefix_setpwent() {
    match read_prefixed(|p| p.passwd_db_file.clone()) {
        None => sys::setpwent_(),
        Some(content) => PREFIX.with(|p| {
            p.borrow_mut().pwent = content.map(|c| glibc::fgetpwents(&c).collect::<Vec<_>>().into_iter());
        }),
    }
}

/// `prefix_getpwent()`.
pub fn prefix_getpwent() -> Option<Passwd> {
    if PREFIX.with(|p| p.borrow().passwd_db_file.is_none()) {
        return sys::getpwent_().map(crate::libshadow::xget::from_pw);
    }
    PREFIX.with(|p| p.borrow_mut().pwent.as_mut()?.next())
}

/// `prefix_endpwent()`.
pub fn prefix_endpwent() {
    if PREFIX.with(|p| p.borrow().passwd_db_file.is_none()) {
        sys::endpwent_();
        return;
    }
    PREFIX.with(|p| p.borrow_mut().pwent = None);
}
