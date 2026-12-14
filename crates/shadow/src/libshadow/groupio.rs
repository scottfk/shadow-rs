//! `lib/groupio.c` and `lib/shadow/group/sgetgrent.c`: `/etc/group` through commonio.

use std::cell::{Cell, RefCell};
use std::mem::ManuallyDrop;

use crate::glibc::{self, Group};
use crate::libshadow::atoi::get_gid;
use crate::libshadow::commonio::{CommonioDb, CommonioEntry, Entry};
use crate::libshadow::defines::GROUP_FILE;
use crate::libshadow::fields::valid_field;
use crate::libshadow::getdef::getdef_unum;
use crate::libshadow::strtok::{astrsep2ls, c_str, stpsep, strsep2arr_exact};
use crate::sys;

/// `sgetgrent()`: exactly four fields, with a gid; the members split at commas, an
/// empty last one dropped.
pub fn sgetgrent(s: &[u8]) -> Option<Group> {
    let mut dup = c_str(s).to_vec();
    stpsep(&mut dup, b"\n");
    let f = strsep2arr_exact(&dup, b":", 4)?;
    if f[2].is_empty() {
        return None;
    }
    let gid = get_gid(&f[2]).ok()?;
    let mut mem = astrsep2ls(&f[3], b",");
    if mem.last().is_some_and(|m| m.is_empty()) {
        mem.pop();
    }
    Some(Group { name: f[0].clone(), passwd: Some(f[1].clone()), gid, mem: Some(mem) })
}

impl Entry for Group {
    fn getname(&self) -> &[u8] {
        &self.name
    }

    fn parse(line: &[u8]) -> Option<Group> {
        sgetgrent(line)
    }

    /// `group_put()`.
    fn put(&self) -> Option<Vec<u8>> {
        if valid_field(Some(&self.name), b":\n") == -1
            || valid_field(self.passwd.as_deref(), b":\n") == -1
            || self.gid == u32::MAX
        {
            return None;
        }
        if let Some(mem) = &self.mem
            && mem.iter().any(|m| valid_field(Some(m), b",:\n") == -1)
        {
            return None;
        }
        glibc::putgrent(self)
    }
}

/// `merge_group_entries()`: `gr2`'s members not already there are added to `gr1`'s,
/// and its line is appended to `gr1`'s.
fn merge_group_entries(gr1: &mut CommonioEntry<Group>, gr2: &CommonioEntry<Group>) {
    let (Some(g1), Some(g2)) = (gr1.eptr.as_mut(), gr2.eptr.as_ref()) else { return };
    let mut line = gr1.line.clone().unwrap_or_default();
    line.push(b'\n');
    line.extend_from_slice(gr2.line.as_deref().unwrap_or_default());
    gr1.line = Some(line);
    let mem = g1.mem.get_or_insert_with(Vec::new);
    for m in g2.mem.iter().flatten() {
        if !mem.contains(m) {
            mem.push(m.clone());
        }
    }
}

/// `group_open_hook()`: with `MAX_MEMBERS_PER_GROUP` set, entries with the same name,
/// password and gid are merged into the first.
///
/// [`gr_open`] runs it after the open, outside the database's borrow, with
/// `max_members` read there: reading `login.defs` for the first time can `exit()`,
/// and gpasswd's cleanups then unlock the group file, which takes the borrow again.
fn group_open_hook(db: &mut CommonioDb<Group>, max_members: u32) -> bool {
    if max_members == 0 {
        return true;
    }
    let mut i = 0;
    while i < db.entries.len() {
        let mut j = i + 1;
        while j < db.entries.len() {
            let same = match (&db.entries[i].eptr, &db.entries[j].eptr) {
                (Some(a), Some(b)) => a.name == b.name && a.passwd == b.passwd && a.gid == b.gid,
                _ => false,
            };
            if same {
                let gr2 = db.entries.remove(j);
                merge_group_entries(&mut db.entries[i], &gr2);
            } else {
                j += 1;
            }
        }
        i += 1;
    }
    true
}

/// `split_groups()`: a changed entry with more than `max_members` members is split
/// into entries of at most that many.
fn split_groups(db: &mut CommonioDb<Group>, max_members: u32) -> bool {
    let max = max_members as usize;
    let mut i = 0;
    while i < db.entries.len() {
        let e = &mut db.entries[i];
        if e.changed
            && let Some(g) = e.eptr.as_mut()
            && g.mem.as_ref().is_some_and(|m| m.len() > max)
        {
            let rest = g.mem.as_mut().map(|m| m.split_off(max)).unwrap_or_default();
            let mut new = g.clone();
            new.mem = Some(rest);
            db.entries.insert(i + 1, CommonioEntry { line: None, eptr: Some(new), changed: true });
        }
        i += 1;
    }
    true
}

/// `group_close_hook()`, with `MAX_MEMBERS_PER_GROUP` as [`gr_close`] read it,
/// outside the database's borrow (see [`group_open_hook`]).
fn group_close_hook(db: &mut CommonioDb<Group>) -> bool {
    let max_members = CLOSE_MAX_MEMBERS.get();
    if max_members == 0 {
        return true;
    }
    split_groups(db, max_members)
}

thread_local! {
    // ManuallyDrop: no destructor for exit() to run, as for C's globals (see sys::exit).
    static GROUP_DB: ManuallyDrop<RefCell<CommonioDb<Group>>> = ManuallyDrop::new(RefCell::new({
        let mut d = CommonioDb::new(GROUP_FILE, 0o644);
        // group_open_hook() is run by gr_open().
        d.close_hook = Some(group_close_hook);
        d
    }));
    /// `MAX_MEMBERS_PER_GROUP` for [`group_close_hook`], read by [`gr_close`].
    static CLOSE_MAX_MEMBERS: Cell<u32> = const { Cell::new(0) };
}

/// Run `f` on the group database.
pub fn with<R>(f: impl FnOnce(&mut CommonioDb<Group>) -> R) -> R {
    GROUP_DB.with(|d| f(&mut d.borrow_mut()))
}

pub fn gr_setdbname(name: &[u8]) -> i32 {
    with(|d| d.setname(name))
}

pub fn gr_dbname() -> Vec<u8> {
    with(|d| d.filename.clone())
}

pub fn gr_lock() -> i32 {
    with(|d| d.lock())
}

/// `gr_open()`: `commonio_open()`, then `group_open_hook()` as its `cio_open_hook`
/// (the last thing it does), here outside the borrow with `login.defs` read in
/// between, as in C.
pub fn gr_open(mode: i32) -> i32 {
    if with(|d| d.open(mode)) == 0 {
        return 0;
    }
    let max_members = getdef_unum("MAX_MEMBERS_PER_GROUP", 0);
    with(|d| {
        if group_open_hook(d, max_members) {
            return 1;
        }
        // commonio_open()'s failed hook: the entries go and the file is closed.
        let e = sys::errno();
        d.abandon_open();
        sys::set_errno(e);
        0
    })
}

pub fn gr_locate(name: &[u8]) -> Option<Group> {
    with(|d| d.locate(name).cloned())
}

pub fn gr_update(gr: &Group) -> i32 {
    with(|d| d.update(gr))
}

/// `gr_close()`: `commonio_close()` runs `group_close_hook()` only when it's to
/// write the file, as the first thing then; `login.defs` is read for it here, before
/// the borrow, which is the same point in C's order.
pub fn gr_close() -> i32 {
    if with(|d| d.isopen && d.changed && !d.readonly) {
        CLOSE_MAX_MEMBERS.set(getdef_unum("MAX_MEMBERS_PER_GROUP", 0));
    }
    with(|d| d.close())
}

pub fn gr_unlock() -> i32 {
    with(|d| d.unlock())
}
