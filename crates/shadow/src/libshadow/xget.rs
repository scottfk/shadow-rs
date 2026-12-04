//! `lib/xgetpwnam.c`, `lib/xgetpwuid.c` and the rest of `lib/xgetXXbyYY.c`: NSS
//! lookups through glibc's reentrant functions, copied out.

use crate::glibc::Passwd;
use crate::sys;

/// A `struct passwd` from NSS as shadow's.
pub fn from_pw(p: sys::Pw) -> Passwd {
    Passwd { name: p.name, passwd: p.passwd, uid: p.uid, gid: p.gid, gecos: p.gecos, dir: p.dir, shell: p.shell }
}

/// `xgetpwnam()`.
pub fn xgetpwnam(name: &[u8]) -> Option<Passwd> {
    sys::getpwnam(name).ok().flatten().map(from_pw)
}

/// `xgetpwuid()`.
pub fn xgetpwuid(uid: u32) -> Option<Passwd> {
    sys::getpwuid(uid).ok().flatten().map(from_pw)
}
