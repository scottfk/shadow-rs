//! `lib/pwio.c` and `lib/shadow/passwd/sgetpwent.c`: `/etc/passwd` through commonio.

use std::cell::RefCell;
use std::mem::ManuallyDrop;

use crate::glibc::{self, Passwd};
use crate::libshadow::atoi::{get_gid, get_uid};
use crate::libshadow::commonio::{CommonioDb, Entry};
use crate::libshadow::defines::{PASSWD_ENTRY_MAX_LENGTH, PASSWD_FILE};
use crate::libshadow::fields::valid_field;
use crate::libshadow::strtok::strsep2arr_exact;

/// `sgetpwent()`: exactly seven fields, with a uid and a gid.
pub fn sgetpwent(s: &[u8]) -> Option<Passwd> {
    let mut dup = crate::libshadow::strtok::c_str(s).to_vec();
    crate::libshadow::strtok::stpsep(&mut dup, b"\n");
    let f = strsep2arr_exact(&dup, b":", 7)?;
    if f[2].is_empty() || f[3].is_empty() {
        return None;
    }
    let uid = get_uid(&f[2]).ok()?;
    let gid = get_gid(&f[3]).ok()?;
    Some(Passwd {
        name: f[0].clone(),
        passwd: Some(f[1].clone()),
        uid,
        gid,
        gecos: Some(f[4].clone()),
        dir: Some(f[5].clone()),
        shell: Some(f[6].clone()),
    })
}

fn len(f: &Option<Vec<u8>>) -> usize {
    f.as_deref().map_or(0, |f| crate::libshadow::strtok::c_str(f).len())
}

impl Entry for Passwd {
    fn getname(&self) -> &[u8] {
        &self.name
    }

    fn parse(line: &[u8]) -> Option<Passwd> {
        sgetpwent(line)
    }

    /// `passwd_put()`.
    fn put(&self) -> Option<Vec<u8>> {
        if valid_field(Some(&self.name), b":\n") == -1
            || valid_field(self.passwd.as_deref(), b":\n") == -1
            || self.uid == u32::MAX
            || self.gid == u32::MAX
            || valid_field(self.gecos.as_deref(), b":\n") == -1
            || valid_field(self.dir.as_deref(), b":\n") == -1
            || valid_field(self.shell.as_deref(), b":\n") == -1
            || self.name.len() + len(&self.passwd) + len(&self.gecos) + len(&self.dir) + len(&self.shell) + 100
                > PASSWD_ENTRY_MAX_LENGTH
        {
            return None;
        }
        glibc::putpwent(self)
    }
}

thread_local! {
    // ManuallyDrop: no destructor for exit() to run, as for C's globals (see sys::exit).
    static PASSWD_DB: ManuallyDrop<RefCell<CommonioDb<Passwd>>> = ManuallyDrop::new(RefCell::new(CommonioDb::new(PASSWD_FILE, 0o644)));
}

/// Run `f` on the passwd database.
pub fn with<R>(f: impl FnOnce(&mut CommonioDb<Passwd>) -> R) -> R {
    PASSWD_DB.with(|d| f(&mut d.borrow_mut()))
}

pub fn pw_setdbname(name: &[u8]) -> i32 {
    with(|d| d.setname(name))
}

pub fn pw_dbname() -> Vec<u8> {
    with(|d| d.filename.clone())
}

pub fn pw_lock() -> i32 {
    with(|d| d.lock())
}

pub fn pw_open(mode: i32) -> i32 {
    with(|d| d.open(mode))
}

pub fn pw_locate(name: &[u8]) -> Option<Passwd> {
    with(|d| d.locate(name).cloned())
}

/// `pw_locate_uid()`.
pub fn pw_locate_uid(uid: u32) -> Option<Passwd> {
    with(|d| {
        d.rewind();
        loop {
            match d.next() {
                Some(p) if p.uid == uid => return Some(p.clone()),
                Some(_) => {}
                None => return None,
            }
        }
    })
}

pub fn pw_update(pw: &Passwd) -> i32 {
    with(|d| d.update(pw))
}

pub fn pw_remove(name: &[u8]) -> i32 {
    with(|d| d.remove(name))
}

pub fn pw_rewind() -> i32 {
    with(|d| d.rewind())
}

pub fn pw_next() -> Option<Passwd> {
    with(|d| d.next().cloned())
}

pub fn pw_close() -> i32 {
    with(|d| d.close())
}

pub fn pw_unlock() -> i32 {
    with(|d| d.unlock())
}
