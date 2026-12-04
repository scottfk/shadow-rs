//! `lib/subordinateio.c`: `/etc/subuid` and `/etc/subgid`. Only the file names so far
//! (`--prefix` sets them); the databases come with `newuidmap` and `newgidmap`.

use std::cell::RefCell;

use crate::libshadow::defines::{SUBGID_FILE, SUBUID_FILE};

thread_local! {
    static SUBUID: RefCell<Vec<u8>> = RefCell::new(SUBUID_FILE.to_vec());
    static SUBGID: RefCell<Vec<u8>> = RefCell::new(SUBGID_FILE.to_vec());
}

/// `sub_uid_setdbname()` (into a 1024-byte buffer).
pub fn sub_uid_setdbname(name: &[u8]) {
    SUBUID.with(|s| *s.borrow_mut() = name[..name.len().min(1023)].to_vec());
}

/// `sub_gid_setdbname()`.
pub fn sub_gid_setdbname(name: &[u8]) {
    SUBGID.with(|s| *s.borrow_mut() = name[..name.len().min(1023)].to_vec());
}
