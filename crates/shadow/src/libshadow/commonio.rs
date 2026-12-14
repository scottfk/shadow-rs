//! `lib/commonio.c`: the account files as lists of lines, locked, read, changed and
//! written back the way every shadow program does it.
//!
//! The lock protocol is what the C programs that stay (`useradd`, `vipw`...) expect:
//! glibc's `lckpwdf()` on `/etc/.pwd.lock` first (unless the file name was changed with
//! `--prefix`), then `<file>.<pid>` holding the pid, hard-linked to `<file>.lock`, with a
//! stale lock (its pid gone) taken over. Writing makes `<file>-` a copy of the old file
//! and replaces the file with a new one through `<file>.cioXXXXXX`.
//!
//! C keeps the entries in a doubly linked list; here it's a vector, with the cursor
//! an index into it.

use std::cell::Cell;
use std::os::fd::{AsRawFd, OwnedFd};

use crate::libshadow::defines::PATH_MAX;
use crate::libshadow::getdef::ChunkReader;
use crate::libshadow::shadowlog::{fprinte, log, log_get_progname};
use crate::libshadow::{nscd, sssd};
use crate::msg;
use crate::sys;

/// What `struct commonio_ops` does for one kind of entry.
pub trait Entry: Clone {
    /// `cio_getname`.
    fn getname(&self) -> &[u8];
    /// `cio_parse` (and `cio_dup`): `None` when the line doesn't parse.
    fn parse(line: &[u8]) -> Option<Self>;
    /// `cio_put`: the line to write (with its newline), or `None` to fail.
    fn put(&self) -> Option<Vec<u8>>;
    /// `cio_dup`: the copy commonio keeps. Some `*_dup()` functions don't copy every
    /// field.
    fn dup(&self) -> Self {
        self.clone()
    }
}

/// `struct commonio_entry`.
#[derive(Debug, Clone)]
pub struct CommonioEntry<T> {
    pub line: Option<Vec<u8>>,
    pub eptr: Option<T>,
    pub changed: bool,
}

/// A hook run after the file is read (`cio_open_hook`) or before it's written
/// (`cio_close_hook`); `false` fails the open or close.
pub type Hook<T> = fn(&mut CommonioDb<T>) -> bool;

/// `struct commonio_db`.
#[derive(Debug)]
pub struct CommonioDb<T> {
    pub filename: Vec<u8>,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub entries: Vec<CommonioEntry<T>>,
    pub cursor: Option<usize>,
    pub changed: bool,
    pub isopen: bool,
    pub locked: bool,
    pub readonly: bool,
    pub setname: bool,
    fp: Option<OwnedFd>,
    pub open_hook: Option<Hook<T>>,
    pub close_hook: Option<Hook<T>>,
}

thread_local! {
    static LOCK_COUNT: Cell<i32> = const { Cell::new(0) };
    static NSCD_NEED_RELOAD: Cell<bool> = const { Cell::new(false) };
}

/// `stprintf_a()` into a buffer of `size` bytes: the text, cut to fit, and whether it
/// fit.
fn bounded(s: Vec<u8>, size: usize) -> (Vec<u8>, bool) {
    if s.len() < size {
        (s, true)
    } else {
        let mut s = s;
        s.truncate(size - 1);
        (s, false)
    }
}

/// `check_link_count()`.
fn check_link_count(file: &[u8], log_: bool) -> bool {
    match sys::stat(file) {
        Err(e) => {
            if log_ {
                sys::set_errno(e.raw_os_error().unwrap_or(0));
                fprinte(&msg!(log_get_progname(), ": ", file, " file stat error"));
            }
            false
        }
        Ok(sb) if sb.nlink != 2 => {
            if log_ {
                log(&msg!(
                    log_get_progname(),
                    ": ",
                    file,
                    ": lock file already used (nlink: ",
                    sb.nlink.to_string(),
                    ")\n"
                ));
            }
            false
        }
        Ok(_) => true,
    }
}

fn set_errno_from(e: &std::io::Error) {
    sys::set_errno(e.raw_os_error().unwrap_or(0));
}

/// `write_full()`.
fn write_full(fd: i32, mut b: &[u8]) -> std::io::Result<()> {
    while !b.is_empty() {
        match sys::write(fd, b) {
            Ok(0) => return Err(std::io::Error::from_raw_os_error(libc::EIO)),
            Ok(n) => b = &b[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// `do_lock_file()`.
fn do_lock_file(file: &[u8], lock: &[u8], log_: bool) -> bool {
    let progname = log_get_progname();
    let fd = match sys::open(file, libc::O_CREAT | libc::O_TRUNC | libc::O_WRONLY, 0o600) {
        Ok(fd) => fd,
        Err(e) => {
            if log_ {
                set_errno_from(&e);
                fprinte(&msg!(progname, ": ", file));
            }
            return false;
        }
    };
    let mut buf = sys::getpid().to_string().into_bytes();
    buf.push(0);
    if let Err(e) = write_full(fd.as_raw_fd(), &buf) {
        if log_ {
            set_errno_from(&e);
            fprinte(&msg!(progname, ": ", file, " file write error"));
        }
        drop(fd);
        let _ = sys::unlink(file);
        return false;
    }
    if let Err(e) = sys::fdatasync(fd.as_raw_fd()) {
        if log_ {
            set_errno_from(&e);
            fprinte(&msg!(progname, ": ", file, " file sync error"));
        }
        drop(fd);
        let _ = sys::unlink(file);
        return false;
    }
    drop(fd);

    if sys::link(file, lock).is_ok() {
        let r = check_link_count(file, log_);
        let _ = sys::unlink(file);
        return r;
    }

    let fd = match sys::open(lock, libc::O_RDWR, 0) {
        Ok(fd) => fd,
        Err(e) => {
            if log_ {
                set_errno_from(&e);
                fprinte(&msg!(progname, ": ", lock));
            }
            let _ = sys::unlink(file);
            sys::set_errno(libc::EINVAL);
            return false;
        }
    };
    let mut b = [0u8; 31];
    let len = sys::read(fd.as_raw_fd(), &mut b);
    drop(fd);
    let len = match len {
        Ok(n) if n > 0 => n,
        _ => {
            if log_ {
                log(&msg!(progname, ": existing lock file ", lock, " without a PID\n"));
            }
            let _ = sys::unlink(file);
            sys::set_errno(libc::EINVAL);
            return false;
        }
    };
    let text = crate::libshadow::strtok::c_str(&b[..len]).to_vec();
    let pid = match crate::libshadow::atoi::get_pid(&text) {
        Ok(p) => p,
        Err(_) => {
            if log_ {
                log(&msg!(progname, ": existing lock file ", lock, " with an invalid PID '", &text, "'\n"));
            }
            let _ = sys::unlink(file);
            sys::set_errno(libc::EINVAL);
            return false;
        }
    };
    if sys::kill(pid, 0) {
        if log_ {
            log(&msg!(progname, ": lock ", lock, " already used by PID ", pid.to_string(), "\n"));
        }
        let _ = sys::unlink(file);
        sys::set_errno(libc::EEXIST);
        return false;
    }
    if let Err(e) = sys::unlink(lock) {
        if log_ {
            set_errno_from(&e);
            fprinte(&msg!(progname, ": cannot get lock ", lock));
        }
        let _ = sys::unlink(file);
        return false;
    }
    let mut r = false;
    match sys::link(file, lock) {
        Ok(()) => r = check_link_count(file, log_),
        Err(e) => {
            if log_ {
                set_errno_from(&e);
                fprinte(&msg!(progname, ": cannot get lock ", lock));
            }
        }
    }
    let _ = sys::unlink(file);
    r
}

/// `fmkstemp_set_perms()`: a new temporary file from `template`, owned and moded as
/// `sb` says (`mode & 0664`).
fn fmkstemp_set_perms(template: &mut Vec<u8>, sb: &sys::Stat) -> Option<OwnedFd> {
    // fmkomstemp(name, 0, 0600): mkostemp(), then fchmod(0600).
    let fd = sys::mkostemp(template, 0).ok()?;
    if sys::fchmod(fd.as_raw_fd(), 0o600).is_err() {
        drop(fd);
        let _ = sys::unlink(template);
        return None;
    }
    if sys::fchown(fd.as_raw_fd(), sb.uid, sb.gid).is_err() || sys::fchmod(fd.as_raw_fd(), sb.mode & 0o664).is_err() {
        drop(fd);
        let _ = sys::unlink(template);
        return None;
    }
    Some(fd)
}

/// `create_backup()`: copy the open file to `<name>-` through a temporary file, with
/// the old file's owner, mode and times.
fn create_backup(name: &[u8], fp: &OwnedFd) -> bool {
    let (mut tmpf, _) = bounded(msg!(name, ".cioXXXXXX"), PATH_MAX);
    let Ok(sb) = sys::fstat(fp.as_raw_fd()) else { return false };
    let Some(bk) = fmkstemp_set_perms(&mut tmpf, &sb) else { return false };
    let mut content = Vec::new();
    let mut ok = sys::lseek_start(fp.as_raw_fd()).is_ok();
    if ok {
        let mut b = vec![0u8; 4096];
        loop {
            match sys::read(fp.as_raw_fd(), &mut b) {
                Ok(0) => break,
                Ok(n) => content.extend_from_slice(&b[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
    }
    if !ok || write_full(bk.as_raw_fd(), &content).is_err() {
        drop(bk);
        let _ = sys::unlink(&tmpf);
        return false;
    }
    if sys::fsync(bk.as_raw_fd()).is_err() {
        drop(bk);
        let _ = sys::unlink(&tmpf);
        return false;
    }
    if sys::close(bk).is_err() {
        let _ = sys::unlink(&tmpf);
        return false;
    }
    let target = bounded(msg!(name, "-"), PATH_MAX).0;
    if sys::rename(&tmpf, &target).is_err() {
        let _ = sys::unlink(&tmpf);
        return false;
    }
    let _ = sys::utime(&target, sb.atime, sb.mtime);
    true
}

/// `name_is_nis()`.
fn name_is_nis(name: &[u8]) -> bool {
    name.starts_with(b"+") || name.starts_with(b"-")
}

/// `dec_lock_count()`.
fn dec_lock_count() {
    let n = LOCK_COUNT.get();
    if n > 0 {
        LOCK_COUNT.set(n - 1);
        if n - 1 == 0 {
            if NSCD_NEED_RELOAD.get() {
                nscd::nscd_flush_cache(b"passwd");
                nscd::nscd_flush_cache(b"group");
                sssd::sssd_flush_cache(sssd::SSSD_DB_PASSWD | sssd::SSSD_DB_GROUP);
                NSCD_NEED_RELOAD.set(false);
            }
            sys::ulckpwdf_();
        }
    }
}

impl<T: Entry> CommonioDb<T> {
    pub fn new(filename: &[u8], st_mode: u32) -> CommonioDb<T> {
        CommonioDb {
            filename: filename.to_vec(),
            st_mode,
            st_uid: 0,
            st_gid: 0,
            entries: Vec::new(),
            cursor: None,
            changed: false,
            isopen: false,
            locked: false,
            readonly: false,
            setname: false,
            fp: None,
            open_hook: None,
            close_hook: None,
        }
    }

    /// `commonio_setname()`: into the 1024-byte `filename` buffer, cut to fit.
    pub fn setname(&mut self, name: &[u8]) -> i32 {
        self.filename = bounded(name.to_vec(), 1024).0;
        self.setname = true;
        1
    }

    /// `commonio_present()`.
    pub fn present(&self) -> bool {
        sys::exists(&self.filename).is_ok()
    }

    /// `commonio_lock_nowait()`.
    pub fn lock_nowait(&mut self, log_: bool) -> i32 {
        if self.locked {
            return 1;
        }
        let file = msg!(&self.filename, ".", sys::getpid().to_string());
        let lock = msg!(&self.filename, ".lock");
        if do_lock_file(&file, &lock, log_) {
            self.locked = true;
            LOCK_COUNT.set(LOCK_COUNT.get() + 1);
            return 1;
        }
        0
    }

    /// `commonio_lock()`.
    pub fn lock(&mut self) -> i32 {
        if !self.setname {
            if LOCK_COUNT.get() == 0 && !sys::lckpwdf_() {
                if sys::geteuid() != 0 {
                    log(&msg!(log_get_progname(), ": Permission denied.\n"));
                }
                return 0;
            }
            if self.lock_nowait(true) != 0 {
                return 1;
            }
            sys::ulckpwdf_();
            return 0;
        }
        const LOCK_TRIES: i32 = 15;
        for i in 0..LOCK_TRIES {
            if i > 0 {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            if self.lock_nowait(i == LOCK_TRIES - 1) != 0 {
                return 1;
            }
            if sys::geteuid() != 0 {
                log(&msg!(log_get_progname(), ": Permission denied.\n"));
                return 0;
            }
        }
        0
    }

    /// `commonio_unlock()`.
    pub fn unlock(&mut self) -> i32 {
        if self.isopen {
            self.readonly = true;
            if self.close() == 0 {
                if self.locked {
                    dec_lock_count();
                }
                return 0;
            }
        }
        if self.locked {
            self.locked = false;
            let (lock, _) = bounded(msg!(&self.filename, ".lock"), 1029);
            let _ = sys::unlink(&lock);
            dec_lock_count();
            return 1;
        }
        0
    }

    /// `commonio_open()`: `mode` is `O_RDONLY` or `O_RDWR`, with `O_CREAT` to start
    /// from nothing when the file doesn't exist.
    pub fn open(&mut self, mode: i32) -> i32 {
        let flags = mode;
        let mode = mode & !libc::O_CREAT;
        if self.isopen || (mode != libc::O_RDONLY && mode != libc::O_RDWR) {
            sys::set_errno(libc::EINVAL);
            return 0;
        }
        self.readonly = mode == libc::O_RDONLY;
        if !self.readonly && !self.locked {
            sys::set_errno(libc::EACCES);
            return 0;
        }
        self.entries.clear();
        self.cursor = None;
        self.changed = false;

        let oflags = (if self.readonly { libc::O_RDONLY } else { libc::O_RDWR })
            | libc::O_NOCTTY
            | libc::O_NONBLOCK
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC;
        let fd = match sys::open(&self.filename, oflags, 0) {
            Ok(fd) => fd,
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                if (flags & libc::O_CREAT) != 0 && errno == libc::ENOENT {
                    self.isopen = true;
                    return 1;
                }
                sys::set_errno(errno);
                return 0;
            }
        };
        let mut reader = ChunkReader::new(fd);
        while let Some(buf) = reader.getline() {
            // stpsep(buf, "\n"): the newline has to come before any NUL.
            let Some(nl) = buf.iter().position(|&c| c == b'\n' || c == 0).filter(|&p| buf[p] == b'\n') else {
                log(&msg!(&self.filename, ": Non-text file.\n"));
                self.entries.clear();
                sys::set_errno(libc::ENOMEM);
                return 0;
            };
            let line = buf[..nl].to_vec();
            let eptr = if name_is_nis(&line) { None } else { T::parse(&line).map(|e| e.dup()) };
            self.entries.push(CommonioEntry { line: Some(line), eptr, changed: false });
        }
        if reader.error {
            self.entries.clear();
            sys::set_errno(reader.errno);
            return 0;
        }
        self.fp = Some(reader.into_fd());
        if let Some(hook) = self.open_hook
            && !hook(self)
        {
            let e = sys::errno();
            self.abandon_open();
            sys::set_errno(e);
            return 0;
        }
        self.isopen = true;
        1
    }

    /// What `commonio_open()` does when its hook fails: the entries go and the file
    /// is closed (for a hook run after [`open`](Self::open), as `gr_open()` does).
    pub fn abandon_open(&mut self) {
        self.entries.clear();
        self.fp = None;
        self.isopen = false;
    }

    /// `write_all()`: the file's new contents, or `None` when an entry can't be
    /// written.
    fn write_all(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for p in &self.entries {
            if p.changed {
                out.extend_from_slice(&p.eptr.as_ref().expect("changed entry without data").put()?);
            } else if let Some(l) = &p.line {
                out.extend_from_slice(l);
                out.push(b'\n');
            }
        }
        Some(out)
    }

    /// `commonio_close()`: write the file out if anything changed.
    pub fn close(&mut self) -> i32 {
        if !self.isopen {
            sys::set_errno(libc::EINVAL);
            return 0;
        }
        self.isopen = false;
        let ok = self.close_inner();
        self.entries.clear();
        self.cursor = None;
        i32::from(ok)
    }

    fn close_inner(&mut self) -> bool {
        if !self.changed || self.readonly {
            self.fp = None;
            return true;
        }
        if let Some(hook) = self.close_hook
            && !hook(self)
        {
            return false;
        }
        let sb = if let Some(fp) = self.fp.take() {
            let Ok(sb) = sys::fstat(fp.as_raw_fd()) else {
                return false;
            };
            let mut errors = !create_backup(&self.filename, &fp);
            if sys::close(fp).is_err() {
                errors = true;
            }
            if errors {
                return false;
            }
            sb
        } else {
            sys::Stat { mode: self.st_mode, uid: self.st_uid, gid: self.st_gid, ..Default::default() }
        };
        let (mut tmpf, fits) = bounded(msg!(&self.filename, ".cioXXXXXX"), PATH_MAX);
        if !fits {
            return false;
        }
        let Some(fp) = fmkstemp_set_perms(&mut tmpf, &sb) else {
            return false;
        };
        let mut errors = false;
        match self.write_all() {
            Some(content) => {
                if write_full(fp.as_raw_fd(), &content).is_err() {
                    errors = true;
                }
            }
            None => errors = true,
        }
        if sys::fsync(fp.as_raw_fd()).is_err() {
            errors = true;
        }
        if sys::close(fp).is_err() {
            errors = true;
        }
        if errors {
            let _ = sys::unlink(&tmpf);
            return false;
        }
        if sys::rename(&tmpf, &self.filename).is_err() {
            return false;
        }
        NSCD_NEED_RELOAD.set(true);
        true
    }

    /// `next_entry_by_name()`: the first entry from `pos` with that name.
    fn next_entry_by_name(&self, pos: usize, name: &[u8]) -> Option<usize> {
        (pos..self.entries.len()).find(|&i| self.entries[i].eptr.as_ref().is_some_and(|e| e.getname() == name))
    }

    /// `commonio_update()`: replace the entry of that name, or add one (before the
    /// first NIS entry).
    pub fn update(&mut self, e: &T) -> i32 {
        if !self.isopen || self.readonly {
            sys::set_errno(libc::EINVAL);
            return 0;
        }
        let name = e.getname().to_vec();
        if let Some(p) = self.next_entry_by_name(0, &name) {
            if self.next_entry_by_name(p + 1, &name).is_some() {
                log(&msg!(
                    "Multiple entries named '",
                    &name,
                    "' in ",
                    &self.filename,
                    ". Please fix this with pwck or grpck.\n"
                ));
                return 0;
            }
            self.entries[p].eptr = Some(e.dup());
            self.entries[p].changed = true;
            self.cursor = Some(p);
            self.changed = true;
            return 1;
        }
        let new = CommonioEntry { line: None, eptr: Some(e.dup()), changed: true };
        // add_one_entry_nis(): before the first entry whose name (or line) is NIS.
        let at = self.entries.iter().position(|p| match &p.eptr {
            Some(x) => name_is_nis(x.getname()),
            None => name_is_nis(p.line.as_deref().unwrap_or(b"")),
        });
        match at {
            Some(i) => {
                self.entries.insert(i, new);
                if let Some(c) = self.cursor
                    && c >= i
                {
                    self.cursor = Some(c + 1);
                }
            }
            None => self.entries.push(new),
        }
        self.changed = true;
        1
    }

    /// `commonio_append()`.
    pub fn append(&mut self, e: &T) -> i32 {
        if !self.isopen || self.readonly {
            sys::set_errno(libc::EINVAL);
            return 0;
        }
        self.entries.push(CommonioEntry { line: None, eptr: Some(e.dup()), changed: true });
        self.changed = true;
        1
    }

    /// `commonio_del_entry()`.
    pub fn del_entry(&mut self, i: usize) -> CommonioEntry<T> {
        match self.cursor {
            Some(c) if c == i => self.cursor = if i + 1 < self.entries.len() { Some(i) } else { None },
            Some(c) if c > i => self.cursor = Some(c - 1),
            _ => {}
        }
        self.changed = true;
        self.entries.remove(i)
    }

    /// `commonio_remove()`.
    pub fn remove(&mut self, name: &[u8]) -> i32 {
        if !self.isopen || self.readonly {
            sys::set_errno(libc::EINVAL);
            return 0;
        }
        let Some(p) = self.next_entry_by_name(0, name) else {
            sys::set_errno(libc::ENOENT);
            return 0;
        };
        if self.next_entry_by_name(p + 1, name).is_some() {
            log(&msg!(
                "Multiple entries named '",
                name,
                "' in ",
                &self.filename,
                ". Please fix this with pwck or grpck.\n"
            ));
            return 0;
        }
        self.del_entry(p);
        1
    }

    /// `commonio_locate()`.
    pub fn locate(&mut self, name: &[u8]) -> Option<&T> {
        if !self.isopen {
            sys::set_errno(libc::EINVAL);
            return None;
        }
        let Some(p) = self.next_entry_by_name(0, name) else {
            sys::set_errno(libc::ENOENT);
            return None;
        };
        self.cursor = Some(p);
        self.entries[p].eptr.as_ref()
    }

    /// `commonio_rewind()`.
    pub fn rewind(&mut self) -> i32 {
        if !self.isopen {
            sys::set_errno(libc::EINVAL);
            return 0;
        }
        self.cursor = None;
        1
    }

    /// `commonio_next()`.
    ///
    /// C's cursor is the entry last returned, `NULL` meaning "before the first";
    /// `cursor_started` tells the two apart here.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<&T> {
        if !self.isopen {
            sys::set_errno(libc::EINVAL);
            return None;
        }
        let mut i = match self.cursor {
            None => 0,
            Some(c) => c + 1,
        };
        while i < self.entries.len() {
            if self.entries[i].eptr.is_some() {
                self.cursor = Some(i);
                return self.entries[i].eptr.as_ref();
            }
            i += 1;
        }
        // C's cursor runs off the end: NULL, which the next call takes as the start.
        self.cursor = None;
        None
    }
}
