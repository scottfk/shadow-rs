//! `lib/subordinateio.c`: `/etc/subuid` and `/etc/subgid` through commonio, and the
//! range checks `newuidmap` and `newgidmap` make.

use std::cell::RefCell;
use std::mem::ManuallyDrop;

use crate::libshadow::atoi::{get_uid, strtou_noneg};
use crate::libshadow::commonio::{CommonioDb, Entry};
use crate::libshadow::defines::{SUBGID_FILE, SUBUID_FILE};
use crate::libshadow::getdef::getdef_ulong;
use crate::libshadow::nss::{IdType, get_subid_nss_handle};
use crate::libshadow::strtok::{c_str, strsep2arr_exact};
use crate::sys;

/// `struct subordinate_range`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubordinateRange {
    pub owner: Vec<u8>,
    pub start: u64,
    pub count: u64,
}

/// `a2ul(&n, s, NULL, 0, min, max)`.
fn a2ul(s: &[u8], min: u64, max: u64) -> Option<u64> {
    let (v, st) = strtou_noneg(s, 0, min, max);
    if st != 0 {
        sys::set_errno(st);
        return None;
    }
    Some(v)
}

impl Entry for SubordinateRange {
    /// No `cio_getname` in C: commonio never asks for it here.
    fn getname(&self) -> &[u8] {
        &self.owner
    }

    /// `subordinate_parse()`: `owner:start:count`, the line under 1024 bytes.
    fn parse(line: &[u8]) -> Option<SubordinateRange> {
        let line = c_str(line);
        if line.len() >= 1024 {
            return None;
        }
        let f = strsep2arr_exact(line, b":", 3)?;
        if f[0].is_empty() || f[1].is_empty() || f[2].is_empty() {
            return None;
        }
        let max_id = u64::from(u32::MAX);
        let start = a2ul(&f[1], 0, max_id)?;
        let count = a2ul(&f[2], 0, (max_id + 1 - start).min(max_id))?;
        Some(SubordinateRange { owner: f[0].clone(), start, count })
    }

    /// `subordinate_put()`.
    fn put(&self) -> Option<Vec<u8>> {
        let mut v = c_str(&self.owner).to_vec();
        v.extend_from_slice(format!(":{}:{}\n", self.start, self.count).as_bytes());
        Some(v)
    }
}

thread_local! {
    // ManuallyDrop: no destructor for exit() to run, as for C's globals (see sys::exit).
    static SUBUID_DB: ManuallyDrop<RefCell<CommonioDb<SubordinateRange>>> = ManuallyDrop::new(RefCell::new(CommonioDb::new(SUBUID_FILE, 0o644)));
    static SUBGID_DB: ManuallyDrop<RefCell<CommonioDb<SubordinateRange>>> = ManuallyDrop::new(RefCell::new(CommonioDb::new(SUBGID_FILE, 0o644)));
}

/// Which file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    Uid,
    Gid,
}

fn with<R>(w: Which, f: impl FnOnce(&mut CommonioDb<SubordinateRange>) -> R) -> R {
    match w {
        Which::Uid => SUBUID_DB.with(|d| f(&mut d.borrow_mut())),
        Which::Gid => SUBGID_DB.with(|d| f(&mut d.borrow_mut())),
    }
}

/// `sub_uid_setdbname()`.
pub fn sub_uid_setdbname(name: &[u8]) {
    with(Which::Uid, |d| d.setname(name));
}

/// `sub_gid_setdbname()`.
pub fn sub_gid_setdbname(name: &[u8]) {
    with(Which::Gid, |d| d.setname(name));
}

/// `sub_uid_dbname()` / `sub_gid_dbname()`.
pub fn dbname(w: Which) -> Vec<u8> {
    with(w, |d| d.filename.clone())
}

/// `sub_uid_open()` / `sub_gid_open()`.
pub fn open(w: Which, mode: i32) -> i32 {
    with(w, |d| d.open(mode))
}

/// `sub_uid_close()` / `sub_gid_close()`.
pub fn close(w: Which) -> i32 {
    with(w, |d| d.close())
}

/// `getpw_uid_or_nam()`: a number is a uid, anything else a name.
fn getpw_uid_or_nam(u: &[u8]) -> Option<u32> {
    match get_uid(u) {
        Ok(uid) => sys::getpwuid_s(uid).map(|p| p.uid),
        Err(_) => sys::getpwnam_s(u).map(|p| p.uid),
    }
}

/// `is_same_user()`.
fn is_same_user(a: &[u8], b: &[u8]) -> bool {
    match (getpw_uid_or_nam(a), getpw_uid_or_nam(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// `find_range()`: a range `owner` may use that includes `val`: by name first, then
/// (in the real `/etc/subuid` and `/etc/subgid` only) by uid.
fn find_range(db: &mut CommonioDb<SubordinateRange>, owner: &[u8], val: u64) -> Option<SubordinateRange> {
    db.rewind();
    while let Some(r) = db.next() {
        if r.count == 0 || r.owner != owner {
            continue;
        }
        let (first, last) = (r.start, r.start.wrapping_add(r.count).wrapping_sub(1));
        if val >= first && val <= last {
            return Some(r.clone());
        }
    }
    if db.filename != SUBUID_FILE && db.filename != SUBGID_FILE {
        return None;
    }
    db.rewind();
    while let Some(r) = db.next() {
        let r = r.clone();
        if r.count == 0 {
            continue;
        }
        let (first, last) = (r.start, r.start.wrapping_add(r.count).wrapping_sub(1));
        if val < first || val > last {
            continue;
        }
        if is_same_user(&r.owner, owner) {
            return Some(r);
        }
    }
    None
}

/// `have_range()`: whether `owner` may use `start` to `start + count - 1`, through
/// as many ranges as it takes.
fn have_range(w: Which, owner: &[u8], mut start: u64, mut count: u64) -> bool {
    if count == 0 {
        return false;
    }
    let doclose = !with(w, |d| d.isopen);
    if doclose {
        // QUIRK: C checks `rc < 0`, which never happens (commonio_open() returns 0
        // or 1), so a file that can't be opened is searched as if empty.
        open(w, libc::O_RDONLY);
    }
    let end = start.wrapping_add(count).wrapping_sub(1);
    let mut ret = false;
    let mut range = with(w, |d| find_range(d, owner, start));
    while let Some(r) = range {
        let last = r.start.wrapping_add(r.count).wrapping_sub(1);
        if last >= start.wrapping_add(count).wrapping_sub(1) {
            ret = true;
            break;
        }
        count = end.wrapping_sub(last);
        start = last.wrapping_add(1);
        range = with(w, |d| find_range(d, owner, start));
    }
    if doclose {
        close(w);
    }
    ret
}

/// `have_sub_uids()` / `have_sub_gids()`: through the subid NSS module if there is
/// one, else the file.
pub fn have_sub_ids(w: Which, owner: &[u8], start: u64, count: u64) -> bool {
    if let Some(h) = get_subid_nss_handle() {
        let t = if w == Which::Uid { IdType::Uid } else { IdType::Gid };
        return h.has_range(owner, start, count, t) == Some(true);
    }
    have_range(w, owner, start, count)
}

/// `want_subuid_file()` / `want_subgid_file()`.
pub fn want_file(w: Which) -> bool {
    if get_subid_nss_handle().is_some() {
        return false;
    }
    let key = if w == Which::Uid { "SUB_UID_COUNT" } else { "SUB_GID_COUNT" };
    getdef_ulong(key, 65536) != 0
}
