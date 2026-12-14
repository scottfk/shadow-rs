//! `lib/shadowio.c`: `/etc/shadow` through commonio.

use std::cell::RefCell;
use std::mem::ManuallyDrop;

use crate::glibc::{self, Spwd};
use crate::libshadow::commonio::{CommonioDb, Entry};
use crate::libshadow::defines::{PASSWD_ENTRY_MAX_LENGTH, SHADOW_FILE};
use crate::libshadow::fields::valid_field;
use crate::libshadow::getdef::getdef_bool;
use crate::libshadow::strtok::c_str;

impl Entry for Spwd {
    fn getname(&self) -> &[u8] {
        &self.namp
    }

    fn parse(line: &[u8]) -> Option<Spwd> {
        glibc::sgetspent(line)
    }

    /// `shadow_put()`.
    fn put(&self) -> Option<Vec<u8>> {
        if valid_field(Some(&self.namp), b":\n") == -1
            || valid_field(self.pwdp.as_deref(), b":\n") == -1
            || c_str(&self.namp).len() + self.pwdp.as_deref().map_or(0, |p| c_str(p).len()) + 1000
                > PASSWD_ENTRY_MAX_LENGTH
        {
            return None;
        }
        glibc::putspent(self)
    }

    /// `__spw_dup()`: shadow 4.20 no longer keeps the minimum password age, so the
    /// copy has none (`sp_min` -1).
    fn dup(&self) -> Spwd {
        Spwd { min: -1, ..self.clone() }
    }
}

thread_local! {
    // ManuallyDrop: no destructor for exit() to run, as for C's globals (see sys::exit).
    static SHADOW_DB: ManuallyDrop<RefCell<CommonioDb<Spwd>>> = ManuallyDrop::new(RefCell::new(CommonioDb::new(SHADOW_FILE, 0o400)));
}

/// Run `f` on the shadow database.
pub fn with<R>(f: impl FnOnce(&mut CommonioDb<Spwd>) -> R) -> R {
    SHADOW_DB.with(|d| f(&mut d.borrow_mut()))
}

pub fn spw_setdbname(name: &[u8]) -> i32 {
    with(|d| d.setname(name))
}

pub fn spw_dbname() -> Vec<u8> {
    with(|d| d.filename.clone())
}

/// `spw_file_present()`: `FORCE_SHADOW`, or the file exists.
pub fn spw_file_present() -> bool {
    if getdef_bool("FORCE_SHADOW") {
        return true;
    }
    with(|d| d.present())
}

pub fn spw_lock() -> i32 {
    with(|d| d.lock())
}

pub fn spw_open(mode: i32) -> i32 {
    with(|d| d.open(mode))
}

pub fn spw_locate(name: &[u8]) -> Option<Spwd> {
    with(|d| d.locate(name).cloned())
}

pub fn spw_update(sp: &Spwd) -> i32 {
    with(|d| d.update(sp))
}

pub fn spw_remove(name: &[u8]) -> i32 {
    with(|d| d.remove(name))
}

pub fn spw_rewind() -> i32 {
    with(|d| d.rewind())
}

pub fn spw_next() -> Option<Spwd> {
    with(|d| d.next().cloned())
}

pub fn spw_close() -> i32 {
    with(|d| d.close())
}

pub fn spw_unlock() -> i32 {
    with(|d| d.unlock())
}
