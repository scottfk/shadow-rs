//! Every call into C: libc and glibc (NSS lookups, `getopt_long()`, `lckpwdf()`,
//! `strtoimax()`, time conversions, syslog), and later libpam and libcrypt. The rest of
//! the crate is safe code on top of these wrappers.
//!
//! The port calls glibc where C shadow calls glibc, so the behavior that comes from
//! glibc (option parsing and its messages, NSS lookups, the `/etc/.pwd.lock` lock, date
//! parsing and formatting in the locale) is glibc's own. What glibc does with the
//! account *files* that shadow writes through `FILE` streams (`putpwent()`,
//! `sgetspent()` and so on) is ported instead, in [`crate::glibc`].

#![allow(clippy::missing_safety_doc)]

use std::ffi::{CStr, CString, c_char, c_int, c_long};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

pub use libc::{gid_t, mode_t, pid_t, uid_t};

/// `struct spwd`, as glibc's `<shadow.h>` has it.
#[repr(C)]
struct CSpwd {
    sp_namp: *mut c_char,
    sp_pwdp: *mut c_char,
    sp_lstchg: c_long,
    sp_min: c_long,
    sp_max: c_long,
    sp_warn: c_long,
    sp_inact: c_long,
    sp_expire: c_long,
    sp_flag: libc::c_ulong,
}

/// `struct option` for `getopt_long()`.
#[repr(C)]
#[derive(Debug)]
struct COption {
    name: *const c_char,
    has_arg: c_int,
    flag: *mut c_int,
    val: c_int,
}

unsafe extern "C" {
    static mut environ: *mut *mut c_char;
    static mut optind: c_int;
    static mut optarg: *mut c_char;
    fn getopt_long(
        argc: c_int,
        argv: *mut *mut c_char,
        optstring: *const c_char,
        longopts: *const COption,
        longindex: *mut c_int,
    ) -> c_int;
    fn lckpwdf() -> c_int;
    fn ulckpwdf() -> c_int;
    fn strtoimax(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> libc::intmax_t;
    fn strtoumax(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> libc::uintmax_t;
    fn getspnam_r(
        name: *const c_char,
        spbuf: *mut CSpwd,
        buf: *mut c_char,
        buflen: libc::size_t,
        spbufp: *mut *mut CSpwd,
    ) -> c_int;
    fn setpwent();
    fn endpwent();
}

/// A string for C, from bytes that may hold a NUL: cut at the first one, as C would
/// see it.
pub fn cstring(b: &[u8]) -> CString {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    // The slice has no NUL.
    CString::new(&b[..end]).unwrap_or_default()
}

/// The bytes of a C string.
///
/// # Safety
///
/// `p` is null or points to a NUL-terminated string.
unsafe fn bytes(p: *const c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's promise.
        Some(unsafe { CStr::from_ptr(p) }.to_bytes().to_vec())
    }
}

pub fn errno() -> c_int {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

pub fn set_errno(e: c_int) {
    // SAFETY: __errno_location() returns this thread's errno.
    unsafe { *libc::__errno_location() = e };
}

/// `strerror(e)`, in the current locale.
pub fn strerror(e: c_int) -> Vec<u8> {
    // SAFETY: strerror returns a valid string; it is copied before anything else runs.
    unsafe { bytes(libc::strerror(e)) }.unwrap_or_default()
}

// --- Process ---

pub fn getuid() -> uid_t {
    // SAFETY: no preconditions.
    unsafe { libc::getuid() }
}

pub fn getgid() -> gid_t {
    // SAFETY: no preconditions.
    unsafe { libc::getgid() }
}

pub fn geteuid() -> uid_t {
    // SAFETY: no preconditions.
    unsafe { libc::geteuid() }
}

pub fn getpid() -> pid_t {
    // SAFETY: no preconditions.
    unsafe { libc::getpid() }
}

pub fn setreuid(r: uid_t, e: uid_t) -> io::Result<()> {
    // SAFETY: no memory involved.
    cvt(unsafe { libc::setreuid(r, e) })
}

pub fn setregid(r: gid_t, e: gid_t) -> io::Result<()> {
    // SAFETY: no memory involved.
    cvt(unsafe { libc::setregid(r, e) })
}

pub fn setuid(u: uid_t) -> io::Result<()> {
    // SAFETY: no memory involved.
    cvt(unsafe { libc::setuid(u) })
}

/// `kill(pid, sig) == 0`.
pub fn kill(pid: pid_t, sig: c_int) -> bool {
    // SAFETY: no memory involved.
    unsafe { libc::kill(pid, sig) == 0 }
}

/// Functions `exit()` runs first, last registered first (C's `atexit()`). The port's
/// thread-locals are never destroyed (see [`exit`]), so the hooks can use them.
static EXIT_HOOKS: std::sync::Mutex<Vec<fn()>> = std::sync::Mutex::new(Vec::new());

/// `atexit(f)`.
pub fn atexit(f: fn()) {
    EXIT_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).push(f);
}

/// `exit(code)`: the [`atexit`] hooks (last registered first), the port's streams,
/// then glibc's `exit()`.
///
/// glibc's `exit()` also runs the thread's Rust TLS destructors, and an `exit()` can
/// come from deep inside a `with(|db| ...)` borrow. So the port's thread-locals are
/// `ManuallyDrop` and register none (C frees nothing at exit either). Code that can
/// exit (a first read of `login.defs`) must run outside the databases' borrows too:
/// the hooks (gpasswd's cleanups) take those borrows again.
pub fn exit(code: c_int) -> ! {
    let hooks: Vec<fn()> = std::mem::take(&mut *EXIT_HOOKS.lock().unwrap_or_else(|e| e.into_inner()));
    for h in hooks.iter().rev() {
        h();
    }
    crate::libshadow::stdio::flush_all();
    // SAFETY: the C streams the port doesn't use are flushed by exit() as in C.
    unsafe { libc::exit(code) }
}

pub fn abort() -> ! {
    // SAFETY: no preconditions.
    unsafe { libc::abort() }
}

fn cvt(r: c_int) -> io::Result<()> {
    if r == -1 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// `fcntl(fd, F_GETFL) != -1`.
pub fn fd_is_open(fd: RawFd) -> bool {
    // SAFETY: F_GETFL takes no pointer.
    unsafe { libc::fcntl(fd, libc::F_GETFL, 0) != -1 }
}

/// `open(path, flags, mode)`, as a raw descriptor (the caller decides what it is).
pub fn open_raw(path: &[u8], flags: c_int, mode: mode_t) -> io::Result<RawFd> {
    let p = cstring(path);
    // SAFETY: p is a valid C string.
    let fd = unsafe { libc::open(p.as_ptr(), flags, mode as libc::c_uint) };
    if fd == -1 { Err(io::Error::last_os_error()) } else { Ok(fd) }
}

/// `open(path, flags, mode)`.
pub fn open(path: &[u8], flags: c_int, mode: mode_t) -> io::Result<OwnedFd> {
    let fd = open_raw(path, flags, mode)?;
    // SAFETY: fd was just opened and is owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn chroot(path: &[u8]) -> io::Result<()> {
    let p = cstring(path);
    // SAFETY: p is a valid C string.
    cvt(unsafe { libc::chroot(p.as_ptr()) })
}

pub fn chdir(path: &[u8]) -> io::Result<()> {
    let p = cstring(path);
    // SAFETY: p is a valid C string.
    cvt(unsafe { libc::chdir(p.as_ptr()) })
}

/// `access(path, F_OK) == 0`.
pub fn exists(path: &[u8]) -> io::Result<()> {
    let p = cstring(path);
    // SAFETY: p is a valid C string.
    cvt(unsafe { libc::access(p.as_ptr(), libc::F_OK) })
}

pub fn link(from: &[u8], to: &[u8]) -> io::Result<()> {
    let (f, t) = (cstring(from), cstring(to));
    // SAFETY: both are valid C strings.
    cvt(unsafe { libc::link(f.as_ptr(), t.as_ptr()) })
}

pub fn unlink(path: &[u8]) -> io::Result<()> {
    let p = cstring(path);
    // SAFETY: p is a valid C string.
    cvt(unsafe { libc::unlink(p.as_ptr()) })
}

pub fn rename(from: &[u8], to: &[u8]) -> io::Result<()> {
    let (f, t) = (cstring(from), cstring(to));
    // SAFETY: both are valid C strings.
    cvt(unsafe { libc::rename(f.as_ptr(), t.as_ptr()) })
}

/// The parts of `struct stat` the port looks at.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stat {
    pub mode: mode_t,
    pub uid: uid_t,
    pub gid: gid_t,
    pub nlink: u64,
    pub atime: i64,
    pub mtime: i64,
}

fn from_stat(sb: &libc::stat) -> Stat {
    Stat {
        mode: sb.st_mode,
        uid: sb.st_uid,
        gid: sb.st_gid,
        nlink: sb.st_nlink,
        atime: sb.st_atime,
        mtime: sb.st_mtime,
    }
}

pub fn stat(path: &[u8]) -> io::Result<Stat> {
    let p = cstring(path);
    let mut sb = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: p is a valid C string and sb has room for a struct stat.
    cvt(unsafe { libc::stat(p.as_ptr(), sb.as_mut_ptr()) })?;
    // SAFETY: the call filled it in.
    let sb = unsafe { sb.assume_init() };
    Ok(from_stat(&sb))
}

pub fn fstat(fd: RawFd) -> io::Result<Stat> {
    let mut sb = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: sb has room for a struct stat.
    cvt(unsafe { libc::fstat(fd, sb.as_mut_ptr()) })?;
    // SAFETY: the call filled it in.
    let sb = unsafe { sb.assume_init() };
    Ok(from_stat(&sb))
}

pub fn fchown(fd: RawFd, uid: uid_t, gid: gid_t) -> io::Result<()> {
    // SAFETY: no memory involved.
    cvt(unsafe { libc::fchown(fd, uid, gid) })
}

pub fn fchmod(fd: RawFd, mode: mode_t) -> io::Result<()> {
    // SAFETY: no memory involved.
    cvt(unsafe { libc::fchmod(fd, mode) })
}

pub fn fsync(fd: RawFd) -> io::Result<()> {
    // SAFETY: no memory involved.
    cvt(unsafe { libc::fsync(fd) })
}

pub fn fdatasync(fd: RawFd) -> io::Result<()> {
    // SAFETY: no memory involved.
    cvt(unsafe { libc::fdatasync(fd) })
}

/// `close(fd)`'s result, for a descriptor the caller owns and gives up.
pub fn close(fd: OwnedFd) -> io::Result<()> {
    use std::os::fd::IntoRawFd;
    let raw = fd.into_raw_fd();
    // SAFETY: the descriptor was owned and isn't used again.
    cvt(unsafe { libc::close(raw) })
}

/// `write(fd, buf)`, once.
pub fn write(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for its length.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

/// `read(fd, buf)`, once.
pub fn read(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for its length.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

pub fn lseek_start(fd: RawFd) -> io::Result<()> {
    // SAFETY: no memory involved.
    let r = unsafe { libc::lseek(fd, 0, libc::SEEK_SET) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// `mkostemp(template, flags)`: the template's `XXXXXX` is replaced in place.
pub fn mkostemp(template: &mut Vec<u8>, flags: c_int) -> io::Result<OwnedFd> {
    let mut t = cstring(template).into_bytes_with_nul();
    // SAFETY: t is a writable NUL-terminated buffer.
    let fd = unsafe { libc::mkostemp(t.as_mut_ptr().cast(), flags) };
    t.pop();
    *template = t;
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd was just opened.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `utime(path, {atime, mtime})`.
pub fn utime(path: &[u8], atime: i64, mtime: i64) -> io::Result<()> {
    let p = cstring(path);
    let ub = libc::utimbuf { actime: atime, modtime: mtime };
    // SAFETY: p and ub are valid.
    cvt(unsafe { libc::utime(p.as_ptr(), &ub) })
}

pub fn time_now() -> i64 {
    // SAFETY: a null argument is allowed.
    unsafe { libc::time(std::ptr::null_mut()) }
}

// --- The environment ---

/// `sanitize_env()`'s walk over `environ`, in place: entries for which `drop` says so
/// are removed by moving the rest down, as C does.
pub fn environ_retain(drop: impl Fn(&[u8]) -> bool) {
    // SAFETY: environ is the process's environment array, NULL-terminated; entries are
    // only moved within it, as sanitize_env() does. No other thread runs yet.
    unsafe {
        let envp = environ;
        if envp.is_null() {
            return;
        }
        let mut cur = envp;
        while !(*cur).is_null() {
            let s = CStr::from_ptr(*cur).to_bytes();
            if drop(s) {
                let mut mv = cur;
                while !(*mv).is_null() {
                    *mv = *mv.add(1);
                    mv = mv.add(1);
                }
            } else {
                cur = cur.add(1);
            }
        }
    }
}

// --- Locale, syslog ---

/// `setlocale(LC_ALL, "")`.
pub fn setlocale_all() {
    // SAFETY: the argument is a valid C string.
    unsafe { libc::setlocale(libc::LC_ALL, c"".as_ptr()) };
}

/// `openlog(ident, LOG_PID, LOG_AUTHPRIV)`; the ident has to stay valid, so it's
/// leaked.
pub fn openlog(ident: &str) {
    let p = Box::leak(cstring(ident.as_bytes()).into_boxed_c_str());
    // SAFETY: p lives for the rest of the process.
    unsafe { libc::openlog(p.as_ptr(), libc::LOG_PID, libc::LOG_AUTHPRIV) };
}

pub fn closelog() {
    // SAFETY: no preconditions.
    unsafe { libc::closelog() };
}

/// `syslog(prio, "%s", msg)`: what C's formatted `syslog()` sends, formatted already.
/// errno is kept, as `SYSLOG()` does.
pub fn syslog(prio: c_int, msg: &[u8]) {
    let e = errno();
    let m = cstring(msg);
    // SAFETY: the format takes one string argument, given.
    unsafe { libc::syslog(prio, c"%s".as_ptr(), m.as_ptr()) };
    set_errno(e);
}

// --- Option parsing ---

/// glibc's `getopt_long()` over a copy of `argv` (which it permutes, as in C).
#[derive(Debug)]
pub struct Getopt {
    _args: Vec<CString>,
    argv: Vec<*mut c_char>,
    opts: CString,
    _names: Vec<CString>,
    longopts: Vec<COption>,
}

/// A long option: name, whether it takes an argument, and the short option it means.
#[derive(Debug, Clone, Copy)]
pub struct LongOpt {
    pub name: &'static str,
    pub has_arg: bool,
    pub val: u8,
}

impl Getopt {
    pub fn new(args: &[Vec<u8>], opts: &str, long: &[LongOpt]) -> Getopt {
        let args: Vec<CString> = args.iter().map(|a| cstring(a)).collect();
        let mut argv: Vec<*mut c_char> = args.iter().map(|a| a.as_ptr().cast_mut()).collect();
        argv.push(std::ptr::null_mut());
        let names: Vec<CString> = long.iter().map(|l| cstring(l.name.as_bytes())).collect();
        let mut longopts: Vec<COption> = long
            .iter()
            .zip(&names)
            .map(|(l, n)| COption {
                name: n.as_ptr(),
                has_arg: c_int::from(l.has_arg),
                flag: std::ptr::null_mut(),
                val: c_int::from(l.val),
            })
            .collect();
        longopts.push(COption { name: std::ptr::null(), has_arg: 0, flag: std::ptr::null_mut(), val: 0 });
        Getopt { _args: args, argv, opts: cstring(opts.as_bytes()), _names: names, longopts }
    }

    /// The next option and its argument, or `None` at the end (`-1`).
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<(c_int, Option<Vec<u8>>)> {
        let argc = (self.argv.len() - 1) as c_int;
        // getopt_long() writes to the array (it permutes the pointers, as glibc does
        // unless POSIXLY_CORRECT is set), so the pointer has to come from a mutable
        // borrow: writing through Vec::as_ptr() is undefined behavior.
        let argv = self.argv.as_mut_ptr();
        // SAFETY: argv is a NULL-terminated array of pointers to strings owned by self,
        // borrowed mutably for the call (getopt_long only permutes the pointers, never
        // the strings); opts and longopts are valid and terminated. optarg points into
        // one of those strings.
        unsafe {
            let c = getopt_long(argc, argv, self.opts.as_ptr(), self.longopts.as_ptr(), std::ptr::null_mut());
            if c == -1 {
                return None;
            }
            Some((c, bytes(optarg)))
        }
    }

    /// `optind = 1`: the next call scans the (already permuted) array again, as
    /// `process_root_flag()` and `process_prefix_flag()` do before and after their pass.
    /// glibc doesn't initialize again (that takes `optind = 0`), but repairs its own
    /// state when `optind` moved back.
    pub fn reset(&mut self) {
        // SAFETY: writing glibc's global; single-threaded.
        unsafe { optind = 1 }
    }

    /// `optind`.
    pub fn optind(&self) -> usize {
        // SAFETY: reading glibc's global; single-threaded.
        unsafe { optind as usize }
    }

    /// `argv[i]` after the permutation.
    pub fn arg(&self, i: usize) -> Vec<u8> {
        // SAFETY: i < argc (callers check), so the pointer is one of ours.
        unsafe { bytes(self.argv[i]) }.unwrap_or_default()
    }

    pub fn argc(&self) -> usize {
        self.argv.len() - 1
    }
}

// --- Numbers ---

/// `strtoimax(s, &end, base)`: the value, how many bytes were used, and errno
/// (0, or `ERANGE`/`EINVAL`).
pub fn strtoimax_(s: &[u8], base: c_int) -> (i64, usize, c_int) {
    let c = cstring(s);
    let mut end: *mut c_char = std::ptr::null_mut();
    set_errno(0);
    // SAFETY: c is a valid C string; end receives a pointer into it.
    let n = unsafe { strtoimax(c.as_ptr(), &mut end, base) };
    let e = errno();
    // SAFETY: end points into c.
    let used = unsafe { end.offset_from(c.as_ptr()) } as usize;
    (n, used, e)
}

/// `strtoumax(s, &end, base)`, as [`strtoimax_`].
pub fn strtoumax_(s: &[u8], base: c_int) -> (u64, usize, c_int) {
    let c = cstring(s);
    let mut end: *mut c_char = std::ptr::null_mut();
    set_errno(0);
    // SAFETY: c is a valid C string; end receives a pointer into it.
    let n = unsafe { strtoumax(c.as_ptr(), &mut end, base) };
    let e = errno();
    // SAFETY: end points into c.
    let used = unsafe { end.offset_from(c.as_ptr()) } as usize;
    (n, used, e)
}

/// `strtoul(s, &end, base)`, as [`strtoimax_`].
pub fn strtoul_(s: &[u8], base: c_int) -> (u64, usize, c_int) {
    let c = cstring(s);
    let mut end: *mut c_char = std::ptr::null_mut();
    set_errno(0);
    // SAFETY: c is a valid C string; end receives a pointer into it.
    let n = unsafe { libc::strtoul(c.as_ptr(), &mut end, base) };
    let e = errno();
    // SAFETY: end points into c.
    let used = unsafe { end.offset_from(c.as_ptr()) } as usize;
    (n, used, e)
}

/// `isspace(c)` in the current locale.
pub fn isspace(c: u8) -> bool {
    // SAFETY: c is an unsigned char value.
    unsafe { libc::isspace(c_int::from(c)) != 0 }
}

// --- Time ---

/// `struct tm`.
pub type Tm = libc::tm;

/// `gmtime_r(&t)`.
pub fn gmtime(t: i64) -> Option<Tm> {
    let mut tm = std::mem::MaybeUninit::<Tm>::zeroed();
    // SAFETY: t and tm are valid.
    let r = unsafe { libc::gmtime_r(&t, tm.as_mut_ptr()) };
    // SAFETY: gmtime_r filled it in when it returned non-null.
    if r.is_null() { None } else { Some(unsafe { tm.assume_init() }) }
}

/// `strftime(buf, size, fmt, tm)`: `None` when it returns 0.
pub fn strftime(size: usize, fmt: &str, tm: &Tm) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; size];
    let f = cstring(fmt.as_bytes());
    // SAFETY: buf has size bytes; f and tm are valid.
    let n = unsafe { libc::strftime(buf.as_mut_ptr().cast(), size, f.as_ptr(), tm) };
    if n == 0 {
        return None;
    }
    buf.truncate(n);
    Some(buf)
}

/// `strptime(s, fmt, tm)`: the rest of `s` after what was parsed, or `None`.
pub fn strptime(s: &[u8], fmt: &str, tm: &mut Tm) -> Option<Vec<u8>> {
    let c = cstring(s);
    let f = cstring(fmt.as_bytes());
    // SAFETY: c, f and tm are valid; the result points into c.
    unsafe {
        let p = libc::strptime(c.as_ptr(), f.as_ptr(), tm);
        bytes(p)
    }
}

/// `timegm(tm)`.
pub fn timegm(tm: &mut Tm) -> i64 {
    // SAFETY: tm is valid.
    unsafe { libc::timegm(tm) }
}

// --- The password file lock ---

/// `lckpwdf() == 0`.
pub fn lckpwdf_() -> bool {
    // SAFETY: no arguments.
    unsafe { lckpwdf() == 0 }
}

pub fn ulckpwdf_() {
    // SAFETY: no arguments.
    unsafe { ulckpwdf() };
}

// --- NSS ---

/// A `struct passwd`, copied out of glibc.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pw {
    pub name: Vec<u8>,
    pub passwd: Option<Vec<u8>>,
    pub uid: uid_t,
    pub gid: gid_t,
    pub gecos: Option<Vec<u8>>,
    pub dir: Option<Vec<u8>>,
    pub shell: Option<Vec<u8>>,
}

/// A `struct spwd`, copied out of glibc.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sp {
    pub namp: Vec<u8>,
    pub pwdp: Option<Vec<u8>>,
    pub lstchg: i64,
    pub min: i64,
    pub max: i64,
    pub warn: i64,
    pub inact: i64,
    pub expire: i64,
    pub flag: u64,
}

/// # Safety
///
/// `p` points to a filled-in `struct passwd`.
unsafe fn pw_from(p: &libc::passwd) -> Pw {
    // SAFETY: the fields are null or strings, per the caller.
    unsafe {
        Pw {
            name: bytes(p.pw_name).unwrap_or_default(),
            passwd: bytes(p.pw_passwd),
            uid: p.pw_uid,
            gid: p.pw_gid,
            gecos: bytes(p.pw_gecos),
            dir: bytes(p.pw_dir),
            shell: bytes(p.pw_shell),
        }
    }
}

/// Call a `*_r` lookup the way `xgetXXbyYY.c` does: from a 0x100-byte buffer, four
/// times bigger on each `ERANGE`. `Ok(None)` is "not found"; the error is the status.
fn grow<T>(mut call: impl FnMut(*mut c_char, usize) -> (c_int, Option<T>)) -> Result<Option<T>, c_int> {
    let mut length: usize = 0x100;
    loop {
        let mut buf = vec![0u8; length];
        let (status, got) = call(buf.as_mut_ptr().cast(), length);
        if status == 0 {
            return Ok(got);
        }
        if status != libc::ERANGE || length == usize::MAX {
            return Err(status);
        }
        length = if length <= usize::MAX / 4 { length * 4 } else { usize::MAX };
    }
}

/// `getpwnam_r()` through [`grow`].
pub fn getpwnam(name: &[u8]) -> Result<Option<Pw>, c_int> {
    let n = cstring(name);
    grow(|buf, len| {
        let mut pw = std::mem::MaybeUninit::<libc::passwd>::zeroed();
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: all pointers are valid for the call; buf has len bytes.
        let st = unsafe { libc::getpwnam_r(n.as_ptr(), pw.as_mut_ptr(), buf, len, &mut res) };
        // SAFETY: when res is set, it points to pw, filled in, with strings in buf.
        let got = (st == 0 && !res.is_null()).then(|| unsafe { pw_from(&*res) });
        (st, got)
    })
}

/// `getpwuid_r()` through [`grow`].
pub fn getpwuid(uid: uid_t) -> Result<Option<Pw>, c_int> {
    grow(|buf, len| {
        let mut pw = std::mem::MaybeUninit::<libc::passwd>::zeroed();
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: as in getpwnam.
        let st = unsafe { libc::getpwuid_r(uid, pw.as_mut_ptr(), buf, len, &mut res) };
        // SAFETY: as in getpwnam.
        let got = (st == 0 && !res.is_null()).then(|| unsafe { pw_from(&*res) });
        (st, got)
    })
}

/// # Safety
///
/// `s` points to a filled-in `struct spwd`.
unsafe fn sp_from(s: &CSpwd) -> Sp {
    // SAFETY: the fields are null or strings, per the caller.
    unsafe {
        Sp {
            namp: bytes(s.sp_namp).unwrap_or_default(),
            pwdp: bytes(s.sp_pwdp),
            lstchg: s.sp_lstchg,
            min: s.sp_min,
            max: s.sp_max,
            warn: s.sp_warn,
            inact: s.sp_inact,
            expire: s.sp_expire,
            flag: s.sp_flag,
        }
    }
}

/// glibc's own `getspnam(name)` (its buffer, grown by doubling, kept between
/// calls): the entry, or errno.
pub fn getspnam(name: &[u8]) -> Result<Sp, c_int> {
    unsafe extern "C" {
        fn getspnam(name: *const c_char) -> *mut CSpwd;
    }
    let n = cstring(name);
    set_errno(0);
    // SAFETY: n is a valid C string; the result is glibc's static entry, copied.
    unsafe {
        let p = getspnam(n.as_ptr());
        if p.is_null() { Err(errno()) } else { Ok(sp_from(&*p)) }
    }
}

/// `xgetspnam()`: `getspnam_r()` through [`grow`].
pub fn xgetspnam(name: &[u8]) -> Option<Sp> {
    let n = cstring(name);
    grow(|buf, len| {
        let mut sp = std::mem::MaybeUninit::<CSpwd>::zeroed();
        let mut res: *mut CSpwd = std::ptr::null_mut();
        // SAFETY: all pointers are valid for the call; buf has len bytes.
        let st = unsafe { getspnam_r(n.as_ptr(), sp.as_mut_ptr(), buf, len, &mut res) };
        // SAFETY: when res is set it points to sp, filled in.
        let got = (st == 0 && !res.is_null()).then(|| unsafe { sp_from(&*res) });
        (st, got)
    })
    .ok()
    .flatten()
}

/// glibc's own `getpwnam(name)`.
pub fn getpwnam_s(name: &[u8]) -> Option<Pw> {
    let n = cstring(name);
    // SAFETY: n is a valid C string; the result is glibc's static entry, copied.
    unsafe {
        let p = libc::getpwnam(n.as_ptr());
        if p.is_null() { None } else { Some(pw_from(&*p)) }
    }
}

/// glibc's own `getpwuid(uid)`.
pub fn getpwuid_s(uid: uid_t) -> Option<Pw> {
    // SAFETY: the result is glibc's static entry, copied.
    unsafe {
        let p = libc::getpwuid(uid);
        if p.is_null() { None } else { Some(pw_from(&*p)) }
    }
}

/// `setpwent()`.
pub fn setpwent_() {
    // SAFETY: no arguments.
    unsafe { setpwent() };
}

/// `endpwent()`.
pub fn endpwent_() {
    // SAFETY: no arguments.
    unsafe { endpwent() };
}

/// glibc's own `getpwent()`.
pub fn getpwent_() -> Option<Pw> {
    // SAFETY: the result is glibc's static entry, copied.
    unsafe {
        let p = libc::getpwent();
        if p.is_null() { None } else { Some(pw_from(&*p)) }
    }
}

/// `getlogin()`.
pub fn getlogin() -> Option<Vec<u8>> {
    // SAFETY: getlogin returns null or a static string, copied at once.
    unsafe { bytes(libc::getlogin()) }
}

// --- Running a command ---

/// `fork()`, then `execve(cmd, argv, envp)` in the child, exiting 127 when the file
/// is missing and 126 (after `on_exec_error`'s message) otherwise. Returns the child's
/// pid.
pub fn spawn(cmd: &[u8], argv: &[&[u8]], envp: &[&[u8]], on_exec_error: &[u8]) -> io::Result<pid_t> {
    let c = cstring(cmd);
    let a: Vec<CString> = argv.iter().map(|s| cstring(s)).collect();
    let mut ap: Vec<*const c_char> = a.iter().map(|s| s.as_ptr()).collect();
    ap.push(std::ptr::null());
    let e: Vec<CString> = envp.iter().map(|s| cstring(s)).collect();
    let mut ep: Vec<*const c_char> = e.iter().map(|s| s.as_ptr()).collect();
    ep.push(std::ptr::null());
    // SAFETY: the child only calls execve, write and _exit on memory prepared before
    // the fork.
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            libc::execve(c.as_ptr(), ap.as_ptr(), ep.as_ptr());
            let e = *libc::__errno_location();
            if e == libc::ENOENT {
                libc::_exit(127);
            }
            // fprinte(): "<prefix>: <strerror>\n", built without allocating.
            let msg = libc::strerror(e);
            libc::write(2, on_exec_error.as_ptr().cast(), on_exec_error.len());
            libc::write(2, c": ".as_ptr().cast(), 2);
            libc::write(2, msg.cast(), libc::strlen(msg));
            libc::write(2, c"\n".as_ptr().cast(), 1);
            libc::_exit(126);
        }
        if pid == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid)
    }
}

/// `waitpid(pid, &status, 0)`: the status, or the error.
pub fn waitpid(pid: pid_t) -> Result<(pid_t, c_int), c_int> {
    let mut st: c_int = 0;
    // SAFETY: st is a valid out-pointer.
    let r = unsafe { libc::waitpid(pid, &mut st, 0) };
    if r == -1 { Err(errno()) } else { Ok((r, st)) }
}

/// The calling process's environment, as `environ` holds it now.
pub fn environment() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    // SAFETY: environ is NULL-terminated; the strings are copied.
    unsafe {
        let mut p = environ;
        if p.is_null() {
            return out;
        }
        while !(*p).is_null() {
            out.push(CStr::from_ptr(*p).to_bytes().to_vec());
            p = p.add(1);
        }
    }
    out
}

/// A buffer the port reads into, cleared on drop (passwords and hashes).
pub fn zero(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: b is a valid &mut u8; the volatile write keeps the compiler from
        // dropping the clearing of memory that is about to be freed.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// `secure_getenv(name)`.
pub fn secure_getenv(name: &str) -> Option<Vec<u8>> {
    unsafe extern "C" {
        fn secure_getenv(name: *const c_char) -> *mut c_char;
    }
    let n = cstring(name.as_bytes());
    // SAFETY: n is a valid C string; the result is null or a string in the
    // environment, copied at once.
    unsafe { bytes(secure_getenv(n.as_ptr())) }
}

// --- C's standard streams ---

unsafe extern "C" {
    static mut stdin: *mut libc::FILE;
    static mut stdout: *mut libc::FILE;
    static mut stderr: *mut libc::FILE;
}

/// Which standard stream.
#[derive(Debug, Clone, Copy)]
pub enum Stream {
    Out,
    Err,
}

fn stream(s: Stream) -> *mut libc::FILE {
    // SAFETY: reading glibc's stream pointers, which are valid for the whole process.
    unsafe {
        match s {
            Stream::Out => stdout,
            Stream::Err => stderr,
        }
    }
}

/// `fwrite(b, 1, len, stream)`: `false` on a short write.
pub fn fwrite(s: Stream, b: &[u8]) -> bool {
    if b.is_empty() {
        return true;
    }
    // SAFETY: b is valid for its length; the stream is glibc's.
    unsafe { libc::fwrite(b.as_ptr().cast(), 1, b.len(), stream(s)) == b.len() }
}

/// `fflush(stream)`.
pub fn fflush(s: Stream) {
    // SAFETY: the stream is glibc's.
    unsafe { libc::fflush(stream(s)) };
}

/// `fgets(buf, size, stdin)`.
pub fn fgets_stdin(size: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; size.max(1)];
    // SAFETY: buf has size bytes; stdin is glibc's.
    let r = unsafe { libc::fgets(buf.as_mut_ptr().cast(), size as c_int, stdin) };
    if r.is_null() {
        zero(&mut buf);
        return None;
    }
    // fgets() can read NULs; the caller looks at the C string anyway, but keep what
    // was read up to the end mark fgets() wrote.
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let v = buf[..n].to_vec();
    zero(&mut buf);
    Some(v)
}

// --- libcrypt ---

#[link(name = "crypt")]
unsafe extern "C" {
    fn crypt(key: *const c_char, salt: *const c_char) -> *mut c_char;
    fn crypt_gensalt(prefix: *const c_char, count: libc::c_ulong, rbytes: *const c_char, nrbytes: c_int)
    -> *mut c_char;
}

/// `crypt(key, salt)`: the result, or `None` (errno set).
pub fn crypt_(key: &[u8], salt: &[u8]) -> Option<Vec<u8>> {
    let mut k = cstring(key).into_bytes_with_nul();
    let s = cstring(salt);
    // SAFETY: both are valid C strings; the result is crypt()'s static buffer, copied
    // at once.
    let r = unsafe { bytes(crypt(k.as_ptr().cast(), s.as_ptr())) };
    zero(&mut k);
    r
}

/// `crypt_gensalt(prefix, count, NULL, 0)`: libxcrypt gets its own entropy.
pub fn crypt_gensalt_(prefix: &[u8], count: u64) -> Option<Vec<u8>> {
    let p = cstring(prefix);
    // SAFETY: p is a valid C string; a null rbytes asks libxcrypt for entropy; the
    // result is a static buffer, copied at once.
    unsafe { bytes(crypt_gensalt(p.as_ptr(), count, std::ptr::null(), 0)) }
}

/// `getentropy(buf)`.
pub fn getentropy(buf: &mut [u8]) -> bool {
    // SAFETY: buf is valid for its length (at most 256 here).
    unsafe { libc::getentropy(buf.as_mut_ptr().cast(), buf.len()) == 0 }
}

// --- PAM ---

pub const PAM_SUCCESS: c_int = 0;
pub const PAM_CONV_ERR: c_int = 19;
pub const PAM_SILENT: c_int = 0x8000;
pub const PAM_CHANGE_EXPIRED_AUTHTOK: c_int = 0x0020;
pub const PAM_PROMPT_ECHO_OFF: c_int = 1;
pub const PAM_PROMPT_ECHO_ON: c_int = 2;
pub const PAM_ERROR_MSG: c_int = 3;
pub const PAM_TEXT_INFO: c_int = 4;

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

type ConvFn = unsafe extern "C" fn(c_int, *mut *const PamMessage, *mut *mut PamResponse, *mut libc::c_void) -> c_int;

#[repr(C)]
struct PamConv {
    conv: Option<ConvFn>,
    appdata_ptr: *mut libc::c_void,
}

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_start(
        service: *const c_char,
        user: *const c_char,
        conv: *const PamConv,
        pamh: *mut *mut libc::c_void,
    ) -> c_int;
    fn pam_chauthtok(pamh: *mut libc::c_void, flags: c_int) -> c_int;
    fn pam_authenticate(pamh: *mut libc::c_void, flags: c_int) -> c_int;
    fn pam_acct_mgmt(pamh: *mut libc::c_void, flags: c_int) -> c_int;
    fn pam_end(pamh: *mut libc::c_void, status: c_int) -> c_int;
    fn pam_strerror(pamh: *mut libc::c_void, errnum: c_int) -> *const c_char;
}

#[link(name = "pam_misc")]
unsafe extern "C" {
    fn misc_conv(
        num_msg: c_int,
        msgm: *mut *const PamMessage,
        response: *mut *mut PamResponse,
        appdata: *mut libc::c_void,
    ) -> c_int;
}

/// A message the PAM modules sent, for a conversation written in Rust.
#[derive(Debug)]
pub struct PamMsg {
    pub style: c_int,
    pub msg: Option<Vec<u8>>,
}

/// A Rust conversation: answers (a response or none) for every message, or `Err` for
/// `PAM_CONV_ERR`. The answers are passwords, so they're [`Pass`]es, cleared when
/// dropped (on the `Err` path too).
///
/// [`Pass`]: crate::libshadow::agetpass::Pass
pub type Converse = dyn FnMut(&[PamMsg]) -> Result<Vec<Option<crate::libshadow::agetpass::Pass>>, ()>;

/// The `pam_conv` function that calls a [`Converse`] (its `appdata_ptr`).
unsafe extern "C" fn rust_conv(
    num_msg: c_int,
    msg: *mut *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata: *mut libc::c_void,
) -> c_int {
    // SAFETY: appdata is the Box<Converse> PamHandle::start() allocated, alive until
    // the handle is dropped after pam_end(), and reached only through this pointer
    // while libpam runs it; msg holds num_msg valid message pointers (Linux-PAM's
    // layout); resp is a valid out-pointer.
    unsafe {
        if num_msg <= 0 {
            return PAM_CONV_ERR;
        }
        let f = &mut *appdata.cast::<Box<Converse>>();
        let msgs: Vec<PamMsg> = (0..num_msg as usize)
            .map(|i| {
                let m = &**msg.add(i);
                PamMsg { style: m.msg_style, msg: bytes(m.msg) }
            })
            .collect();
        let Ok(answers) = f(&msgs) else {
            *resp = std::ptr::null_mut();
            return PAM_CONV_ERR;
        };
        // libpam frees the array and the strings with free().
        let r = libc::calloc(num_msg as usize, std::mem::size_of::<PamResponse>()).cast::<PamResponse>();
        if r.is_null() {
            return PAM_CONV_ERR;
        }
        for (i, a) in answers.iter().enumerate().take(num_msg as usize) {
            let p = &mut *r.add(i);
            p.resp_retcode = 0;
            p.resp = match a {
                // strdup() of the answer as a C string, copied straight into libpam's
                // buffer: no intermediate copy is left behind in freed memory.
                Some(v) => {
                    let v = crate::libshadow::strtok::c_str(&v.0);
                    let d = libc::malloc(v.len() + 1).cast::<u8>();
                    if !d.is_null() {
                        std::ptr::copy_nonoverlapping(v.as_ptr(), d, v.len());
                        *d.add(v.len()) = 0;
                    }
                    d.cast()
                }
                None => std::ptr::null_mut(),
            };
        }
        // The answers (passwords) are cleared as they're dropped here.
        drop(answers);
        *resp = r;
        PAM_SUCCESS
    }
}

/// A PAM handle.
///
/// libpam keeps `conv` and its `appdata_ptr` (`rust`) until `pam_end()`, so both are
/// heap allocations owned through raw pointers (from `Box::into_raw()`): moving the
/// handle moves only the pointers, and no `Box` is left whose uniqueness a later
/// access through libpam's copy would violate. They're freed after `pam_end()`.
pub struct PamHandle {
    h: *mut libc::c_void,
    conv: *mut PamConv,
    /// Null with libpam_misc's conversation.
    rust: *mut Box<Converse>,
}

impl std::fmt::Debug for PamHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PamHandle").field("h", &self.h).finish_non_exhaustive()
    }
}

impl PamHandle {
    /// `pam_start(service, user, &conv, &pamh)`, with libpam_misc's `misc_conv()`
    /// (`None`) or a Rust conversation.
    pub fn start(service: &str, user: &[u8], rust: Option<Box<Converse>>) -> Result<PamHandle, c_int> {
        let s = cstring(service.as_bytes());
        let u = cstring(user);
        let rust: *mut Box<Converse> = rust.map_or(std::ptr::null_mut(), |r| Box::into_raw(Box::new(r)));
        let conv = Box::into_raw(Box::new(if rust.is_null() {
            PamConv { conv: Some(misc_conv), appdata_ptr: std::ptr::null_mut() }
        } else {
            PamConv { conv: Some(rust_conv), appdata_ptr: rust.cast() }
        }));
        // From here on the handle owns conv and rust, and frees them when dropped.
        let mut handle = PamHandle { h: std::ptr::null_mut(), conv, rust };
        // SAFETY: s and u are valid C strings; conv (and what its appdata points to)
        // stays allocated until the handle is dropped, after pam_end(); h receives the
        // handle.
        let r = unsafe { pam_start(s.as_ptr(), u.as_ptr(), handle.conv, &mut handle.h) };
        if r != PAM_SUCCESS {
            // pam_start() leaves no handle behind on failure.
            handle.h = std::ptr::null_mut();
            return Err(r);
        }
        Ok(handle)
    }

    /// `pam_chauthtok(pamh, flags)`.
    pub fn chauthtok(&mut self, flags: c_int) -> c_int {
        // SAFETY: h is a live handle.
        unsafe { pam_chauthtok(self.h, flags) }
    }

    /// `pam_authenticate(pamh, flags)`.
    pub fn authenticate(&mut self, flags: c_int) -> c_int {
        // SAFETY: h is a live handle.
        unsafe { pam_authenticate(self.h, flags) }
    }

    /// `pam_acct_mgmt(pamh, flags)`.
    pub fn acct_mgmt(&mut self, flags: c_int) -> c_int {
        // SAFETY: h is a live handle.
        unsafe { pam_acct_mgmt(self.h, flags) }
    }

    /// `pam_strerror(pamh, errnum)`.
    pub fn strerror(&self, errnum: c_int) -> Vec<u8> {
        // SAFETY: h is a live handle; the result is a static string, copied.
        unsafe { bytes(pam_strerror(self.h, errnum)) }.unwrap_or_default()
    }

    /// `pam_end(pamh, status)`; the conversation is freed afterward.
    pub fn end(mut self, status: c_int) -> c_int {
        // SAFETY: h is a live handle, ended once (self is consumed, and h cleared so
        // the drop doesn't see it again).
        let r = unsafe { pam_end(self.h, status) };
        self.h = std::ptr::null_mut();
        r
    }
}

impl Drop for PamHandle {
    fn drop(&mut self) {
        if !self.h.is_null() {
            // Never ended: libpam may still use the conversation (a module's cleanup
            // at exit, say), so leave it allocated rather than free it under libpam.
            return;
        }
        // SAFETY: both came from Box::into_raw() in start() and are freed only here,
        // once; libpam no longer holds them (pam_end() was called, or pam_start()
        // failed).
        unsafe {
            drop(Box::from_raw(self.conv));
            if !self.rust.is_null() {
                drop(Box::from_raw(self.rust));
            }
        }
    }
}

// --- readpassphrase() (lib/readpassphrase.c, from OpenBSD via libbsd) ---

pub const RPP_ECHO_ON: c_int = 0x01;
pub const RPP_REQUIRE_TTY: c_int = 0x02;
pub const RPP_STDIN: c_int = 0x20;

const NSIG: usize = 65;

static SIGNO: [std::sync::atomic::AtomicBool; NSIG] = [const { std::sync::atomic::AtomicBool::new(false) }; NSIG];

extern "C" fn rpp_handler(s: c_int) {
    if let Some(f) = SIGNO.get(s as usize) {
        f.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// `readpassphrase(prompt, buf, bufsiz, flags)`: the passphrase (at most
/// `bufsiz - 1` bytes, the rest of the line dropped), or `None` with errno set. The
/// caller clears what it gets.
// The empty loop retries tcsetattr() when a signal interrupts it, as C does.
#[allow(clippy::missing_spin_loop)]
pub fn readpassphrase(prompt: &[u8], bufsiz: usize, flags: c_int) -> Option<Vec<u8>> {
    if bufsiz == 0 {
        set_errno(libc::EINVAL);
        return None;
    }
    let sigs = [
        libc::SIGALRM,
        libc::SIGHUP,
        libc::SIGINT,
        libc::SIGPIPE,
        libc::SIGQUIT,
        libc::SIGTERM,
        libc::SIGTSTP,
        libc::SIGTTIN,
        libc::SIGTTOU,
    ];
    // SAFETY: plain system calls on descriptors this function opens or the standard
    // ones, termios and sigaction structures on the stack, and a signal handler that
    // only stores to atomics.
    unsafe {
        loop {
            for s in &SIGNO {
                s.store(false, std::sync::atomic::Ordering::SeqCst);
            }
            let mut nr: isize;
            let mut input: c_int;
            let output: c_int;
            if flags & RPP_STDIN != 0 || {
                input = libc::open(c"/dev/tty".as_ptr(), libc::O_RDWR);
                input == -1
            } {
                if flags & RPP_REQUIRE_TTY != 0 {
                    set_errno(libc::ENOTTY);
                    return None;
                }
                input = 0;
                output = 2;
            } else {
                output = input;
            }
            let mut oterm: libc::termios = std::mem::zeroed();
            let mut term: libc::termios;
            if input != 0 && libc::tcgetattr(input, &mut oterm) == 0 {
                term = oterm;
                if flags & RPP_ECHO_ON == 0 {
                    term.c_lflag &= !(libc::ECHO | libc::ECHONL);
                }
                libc::tcsetattr(input, libc::TCSAFLUSH, &term);
            } else {
                term = std::mem::zeroed();
                term.c_lflag |= libc::ECHO;
                oterm = std::mem::zeroed();
                oterm.c_lflag |= libc::ECHO;
            }
            let mut sa: libc::sigaction = std::mem::zeroed();
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;
            sa.sa_sigaction = rpp_handler as *const () as usize;
            let mut saved: Vec<libc::sigaction> = Vec::with_capacity(sigs.len());
            for &s in &sigs {
                let mut old: libc::sigaction = std::mem::zeroed();
                libc::sigaction(s, &sa, &mut old);
                saved.push(old);
            }
            if flags & RPP_STDIN == 0 {
                libc::write(output, prompt.as_ptr().cast(), prompt.len());
            }
            let mut buf: Vec<u8> = Vec::with_capacity(bufsiz);
            let end = bufsiz - 1;
            loop {
                let mut ch = 0u8;
                nr = libc::read(input, (&mut ch as *mut u8).cast(), 1);
                if nr != 1 || ch == b'\n' || ch == b'\r' {
                    break;
                }
                if buf.len() < end {
                    buf.push(ch);
                }
            }
            let save_errno = errno();
            if term.c_lflag & libc::ECHO == 0 {
                libc::write(output, c"\n".as_ptr().cast(), 1);
            }
            let same = libc::memcmp(
                (&term as *const libc::termios).cast(),
                (&oterm as *const libc::termios).cast(),
                std::mem::size_of::<libc::termios>(),
            ) == 0;
            if !same {
                let sigttou = SIGNO[libc::SIGTTOU as usize].load(std::sync::atomic::Ordering::SeqCst);
                while libc::tcsetattr(input, libc::TCSAFLUSH, &oterm) == -1
                    && errno() == libc::EINTR
                    && !SIGNO[libc::SIGTTOU as usize].load(std::sync::atomic::Ordering::SeqCst)
                {}
                SIGNO[libc::SIGTTOU as usize].store(sigttou, std::sync::atomic::Ordering::SeqCst);
            }
            for (i, &s) in [
                libc::SIGALRM,
                libc::SIGHUP,
                libc::SIGINT,
                libc::SIGQUIT,
                libc::SIGPIPE,
                libc::SIGTERM,
                libc::SIGTSTP,
                libc::SIGTTIN,
                libc::SIGTTOU,
            ]
            .iter()
            .enumerate()
            {
                // Restored in C's order (SIGQUIT before SIGPIPE), each from its own save.
                let idx = sigs.iter().position(|&x| x == s).unwrap_or(i);
                libc::sigaction(s, &saved[idx], std::ptr::null_mut());
            }
            if input != 0 {
                libc::close(input);
            }
            let mut need_restart = false;
            for (i, f) in SIGNO.iter().enumerate() {
                if f.load(std::sync::atomic::Ordering::SeqCst) {
                    libc::kill(libc::getpid(), i as c_int);
                    if i as c_int == libc::SIGTSTP || i as c_int == libc::SIGTTIN || i as c_int == libc::SIGTTOU {
                        need_restart = true;
                    }
                }
            }
            if need_restart {
                zero(&mut buf);
                continue;
            }
            if save_errno != 0 {
                set_errno(save_errno);
            }
            if nr == -1 {
                zero(&mut buf);
                return None;
            }
            return Some(buf);
        }
    }
}

/// `pam_strerror(NULL, errnum)`, for when `pam_start()` left no handle (Linux-PAM
/// doesn't look at it).
pub fn pam_strerror_nohandle(errnum: c_int) -> Vec<u8> {
    // SAFETY: Linux-PAM's pam_strerror() ignores the handle; the result is a static
    // string, copied.
    unsafe { bytes(pam_strerror(std::ptr::null_mut(), errnum)) }.unwrap_or_default()
}

/// The shells `getusershell()` lists (glibc reads `/etc/shells`, with its defaults
/// when the file is missing), from `setusershell()` to `endusershell()`.
pub fn usershells() -> Vec<Vec<u8>> {
    unsafe extern "C" {
        fn setusershell();
        fn getusershell() -> *mut c_char;
        fn endusershell();
    }
    let mut v = Vec::new();
    // SAFETY: the glibc iteration; each string is copied before the next call.
    unsafe {
        setusershell();
        while let Some(s) = bytes(getusershell()) {
            v.push(s);
        }
        endusershell();
    }
    v
}

/// `access(path, mode) == 0` (with the real ids).
pub fn access(path: &[u8], mode: c_int) -> bool {
    let p = cstring(path);
    // SAFETY: p is a valid C string.
    unsafe { libc::access(p.as_ptr(), mode) == 0 }
}

/// `setbuf(stdout, NULL); setbuf(stderr, NULL)`.
pub fn unbuffer_stdio() {
    // SAFETY: glibc's streams, before anything was written to them.
    unsafe {
        libc::setbuf(stdout, std::ptr::null_mut());
        libc::setbuf(stderr, std::ptr::null_mut());
    }
}

/// `perror(s)`: "s: strerror(errno)" on stderr.
pub fn perror(s: &[u8]) {
    let c = cstring(s);
    // SAFETY: c is a valid C string.
    unsafe { libc::perror(c.as_ptr()) };
}

/// A `struct group`, copied out of glibc.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gr {
    pub name: Vec<u8>,
    pub passwd: Option<Vec<u8>>,
    pub gid: gid_t,
    pub mem: Vec<Vec<u8>>,
}

/// # Safety
///
/// `g` points to a filled-in `struct group`.
unsafe fn gr_from(g: &libc::group) -> Gr {
    // SAFETY: the fields are null or strings, the member list null-terminated.
    unsafe {
        let mut mem = Vec::new();
        if !g.gr_mem.is_null() {
            let mut p = g.gr_mem;
            while !(*p).is_null() {
                mem.push(CStr::from_ptr(*p).to_bytes().to_vec());
                p = p.add(1);
            }
        }
        Gr { name: bytes(g.gr_name).unwrap_or_default(), passwd: bytes(g.gr_passwd), gid: g.gr_gid, mem }
    }
}

/// `xgetgrnam(name)`: `getgrnam_r()` through [`grow`].
pub fn xgetgrnam(name: &[u8]) -> Option<Gr> {
    let n = cstring(name);
    grow(|buf, len| {
        let mut g = std::mem::MaybeUninit::<libc::group>::zeroed();
        let mut res: *mut libc::group = std::ptr::null_mut();
        // SAFETY: all pointers are valid for the call; buf has len bytes.
        let st = unsafe { libc::getgrnam_r(n.as_ptr(), g.as_mut_ptr(), buf, len, &mut res) };
        // SAFETY: when res is set it points to g, filled in.
        let got = (st == 0 && !res.is_null()).then(|| unsafe { gr_from(&*res) });
        (st, got)
    })
    .ok()
    .flatten()
}

/// `xgetgrgid(gid)`: `getgrgid_r()` through [`grow`].
pub fn xgetgrgid(gid: gid_t) -> Option<Gr> {
    grow(|buf, len| {
        let mut g = std::mem::MaybeUninit::<libc::group>::zeroed();
        let mut res: *mut libc::group = std::ptr::null_mut();
        // SAFETY: as in getgrnam.
        let st = unsafe { libc::getgrgid_r(gid, g.as_mut_ptr(), buf, len, &mut res) };
        // SAFETY: as in getgrnam.
        let got = (st == 0 && !res.is_null()).then(|| unsafe { gr_from(&*res) });
        (st, got)
    })
    .ok()
    .flatten()
}

/// glibc's own `getgrnam(name)`.
pub fn getgrnam(name: &[u8]) -> Option<Gr> {
    let n = cstring(name);
    // SAFETY: n is a valid C string; the result is glibc's static entry, copied.
    unsafe {
        let g = libc::getgrnam(n.as_ptr());
        if g.is_null() { None } else { Some(gr_from(&*g)) }
    }
}

/// glibc's own `getgrgid(gid)`.
pub fn getgrgid(gid: gid_t) -> Option<Gr> {
    // SAFETY: the result is glibc's static entry, copied.
    unsafe {
        let g = libc::getgrgid(gid);
        if g.is_null() { None } else { Some(gr_from(&*g)) }
    }
}

/// `setgrent()`, then every `getgrent()`, then `endgrent()`.
pub fn all_groups() -> Vec<Gr> {
    let mut v = Vec::new();
    // SAFETY: the glibc iteration; each entry is copied before the next call.
    unsafe {
        libc::setgrent();
        loop {
            let g = libc::getgrent();
            if g.is_null() {
                break;
            }
            v.push(gr_from(&*g));
        }
        libc::endgrent();
    }
    v
}

/// A gshadow entry's password and members.
pub type SgPassMem = (Option<Vec<u8>>, Vec<Vec<u8>>);

/// `getsgnam(name)`: the `/etc/gshadow` entry's password and members.
pub fn getsgnam(name: &[u8]) -> Option<SgPassMem> {
    #[repr(C)]
    struct CSgrp {
        sg_namp: *mut c_char,
        sg_passwd: *mut c_char,
        sg_adm: *mut *mut c_char,
        sg_mem: *mut *mut c_char,
    }
    unsafe extern "C" {
        fn getsgnam(name: *const c_char) -> *mut CSgrp;
    }
    let n = cstring(name);
    // SAFETY: n is a valid C string; the result is glibc's static entry, copied.
    unsafe {
        let p = getsgnam(n.as_ptr());
        if p.is_null() {
            return None;
        }
        let s = &*p;
        let mut mem = Vec::new();
        if !s.sg_mem.is_null() {
            let mut q = s.sg_mem;
            while !(*q).is_null() {
                mem.push(CStr::from_ptr(*q).to_bytes().to_vec());
                q = q.add(1);
            }
        }
        Some((bytes(s.sg_passwd), mem))
    }
}

/// `endspent(); endsgent(); endpwent(); endgrent();`.
pub fn end_all_ents() {
    unsafe extern "C" {
        fn endspent();
        fn endsgent();
    }
    // SAFETY: no arguments.
    unsafe {
        endspent();
        endsgent();
        libc::endpwent();
        libc::endgrent();
    }
}

/// `getgroups()` (`agetgroups()`): the supplementary groups.
pub fn getgroups() -> Option<Vec<gid_t>> {
    // SAFETY: a zero-sized query, then a buffer of the size it gave.
    unsafe {
        let n = libc::getgroups(0, std::ptr::null_mut());
        if n == -1 {
            return None;
        }
        let mut v = vec![0 as gid_t; n.max(1) as usize];
        let n = libc::getgroups(v.len() as c_int, v.as_mut_ptr());
        if n == -1 {
            return None;
        }
        v.truncate(n as usize);
        Some(v)
    }
}

/// `setgroups(n, gids) == 0`.
pub fn setgroups(gids: &[gid_t]) -> bool {
    // SAFETY: gids is valid for its length.
    unsafe { libc::setgroups(gids.len(), gids.as_ptr()) == 0 }
}

/// `setgid(gid) == 0`.
pub fn setgid(gid: gid_t) -> bool {
    // SAFETY: no memory involved.
    unsafe { libc::setgid(gid) == 0 }
}

/// `ttyname(0)`.
pub fn ttyname0() -> Option<Vec<u8>> {
    // SAFETY: the result is null or a static string, copied at once.
    unsafe { bytes(libc::ttyname(0)) }
}

/// `fork()`.
pub fn fork() -> pid_t {
    // SAFETY: the port runs one thread.
    unsafe { libc::fork() }
}

/// `waitpid(pid, &st, WUNTRACED)`: (pid, status), errno on -1.
pub fn waitpid_untraced(pid: pid_t) -> (pid_t, c_int) {
    let mut st: c_int = 0;
    // SAFETY: st is a valid out-pointer.
    let r = unsafe { libc::waitpid(pid, &mut st, libc::WUNTRACED) };
    (r, st)
}

/// `signal(sig, SIG_IGN)` or `SIG_DFL`.
pub fn signal_ign(sig: c_int, ignore: bool) {
    // SAFETY: setting a standard disposition.
    unsafe { libc::signal(sig, if ignore { libc::SIG_IGN } else { libc::SIG_DFL }) };
}

/// `signal(sig, handler)`.
pub fn signal_handler(sig: c_int, handler: extern "C" fn(c_int)) {
    // SAFETY: the handler is an extern "C" function.
    unsafe { libc::signal(sig, handler as libc::sighandler_t) };
}

/// `execle(file, argv..., envp)` (argv as given, argv[0] included); returns errno.
pub fn exec(file: &[u8], argv: &[&[u8]], envp: &[Vec<u8>]) -> c_int {
    let f = cstring(file);
    let a: Vec<CString> = argv.iter().map(|s| cstring(s)).collect();
    let mut ap: Vec<*const c_char> = a.iter().map(|s| s.as_ptr()).collect();
    ap.push(std::ptr::null());
    let e: Vec<CString> = envp.iter().map(|s| cstring(s)).collect();
    let mut ep: Vec<*const c_char> = e.iter().map(|s| s.as_ptr()).collect();
    ep.push(std::ptr::null());
    // SAFETY: all arrays are NULL-terminated arrays of valid C strings.
    unsafe { libc::execve(f.as_ptr(), ap.as_ptr(), ep.as_ptr()) };
    errno()
}

/// `isatty(fd)`.
pub fn isatty(fd: c_int) -> bool {
    // SAFETY: no memory involved.
    unsafe { libc::isatty(fd) == 1 }
}

/// `tcgetattr(0, ...)`, kept for [`tty_restore`].
static SAVED_TTY: std::sync::Mutex<Option<libc::termios>> = std::sync::Mutex::new(None);

/// `GTTY(0, &sgtty)`: save fd 0's terminal modes.
pub fn tty_save() {
    // SAFETY: t is a valid termios to fill.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        libc::tcgetattr(0, &mut t);
        *SAVED_TTY.lock().unwrap_or_else(|e| e.into_inner()) = Some(t);
    }
}

/// `STTY(0, &sgtty)`: restore them (from a signal handler: no allocation).
pub fn tty_restore() {
    if let Ok(g) = SAVED_TTY.try_lock()
        && let Some(t) = g.as_ref()
    {
        // SAFETY: t is a valid termios.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, t) };
    }
}

/// `write(1, "\n", 1); _exit(code)`.
pub fn newline_and_exit(code: c_int) -> ! {
    // SAFETY: writing a static byte, then _exit.
    unsafe {
        libc::write(1, c"\n".as_ptr().cast(), 1);
        libc::_exit(code)
    }
}

// --- newuidmap/newgidmap ---

/// A `dlopen()`ed library.
#[derive(Debug)]
pub struct Dl {
    h: *mut libc::c_void,
}

// SAFETY: a dlopen() handle isn't tied to a thread, and glibc's dlsym() may be called
// on it from any thread (it's only ever read).
unsafe impl Send for Dl {}
// SAFETY: as above: &Dl only reaches dlsym().
unsafe impl Sync for Dl {}

impl Dl {
    /// `dlopen(name, RTLD_LAZY)`, or `dlerror()`'s text.
    pub fn open(name: &[u8]) -> Result<Dl, Vec<u8>> {
        let n = cstring(name);
        // SAFETY: n is a valid C string; dlerror's result is copied at once.
        unsafe {
            let h = libc::dlopen(n.as_ptr(), libc::RTLD_LAZY);
            if h.is_null() {
                return Err(bytes(libc::dlerror()).unwrap_or_default());
            }
            Ok(Dl { h })
        }
    }

    /// `dlsym(h, sym) != NULL`.
    pub fn has(&self, sym: &str) -> bool {
        let s = cstring(sym.as_bytes());
        // SAFETY: h is a live handle, s a valid C string.
        unsafe { !libc::dlsym(self.h, s.as_ptr()).is_null() }
    }

    /// The module's `shadow_subid_has_range()`: `Some(found)` when it succeeds.
    pub fn subid_has_range(&self, owner: &[u8], start: u64, count: u64, idtype: c_int) -> Option<bool> {
        type HasRange = unsafe extern "C" fn(*const c_char, libc::c_ulong, libc::c_ulong, c_int, *mut bool) -> c_int;
        let s = cstring(b"shadow_subid_has_range");
        let o = cstring(owner);
        // SAFETY: the symbol has the libsubid plugin signature (subid.h); o is a valid
        // C string and found a valid out-pointer.
        unsafe {
            let f = libc::dlsym(self.h, s.as_ptr());
            if f.is_null() {
                return None;
            }
            let f: HasRange = std::mem::transmute(f);
            let mut found = false;
            // SUBID_STATUS_SUCCESS is 0.
            if f(o.as_ptr(), start, count, idtype, &mut found) == 0 { Some(found) } else { None }
        }
    }
}

/// `prctl(PR_SET_KEEPCAPS, 1) != -1`.
pub fn prctl_keepcaps() -> bool {
    // SAFETY: no memory involved.
    unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1 as libc::c_ulong) != -1 }
}

/// `seteuid(uid) == 0`.
pub fn seteuid(uid: uid_t) -> bool {
    // SAFETY: no memory involved.
    unsafe { libc::seteuid(uid) == 0 }
}

/// `capset()` with the first word of capabilities as both effective and permitted,
/// the rest cleared (`_LINUX_CAPABILITY_VERSION_3`).
pub fn capset_first(effective: u32) -> bool {
    #[repr(C)]
    struct Hdr {
        version: u32,
        pid: c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let hdr = Hdr { version: 0x2008_0522, pid: 0 };
    let data =
        [Data { effective, permitted: effective, inheritable: 0 }, Data { effective: 0, permitted: 0, inheritable: 0 }];
    // SAFETY: the header and two data words, as capset(2) takes them.
    unsafe { libc::syscall(libc::SYS_capset, &hdr, data.as_ptr()) == 0 }
}

/// `samedev_openat()`: `openat2(dirfd, path, {flags, RESOLVE_NO_XDEV |
/// RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS})`; errno on failure.
pub fn samedev_openat(dirfd: RawFd, path: &str, flags: c_int) -> Result<OwnedFd, c_int> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let p = cstring(path.as_bytes());
    let how = OpenHow { flags: flags as u64, mode: 0, resolve: 0x01 | 0x04 | 0x02 };
    // SAFETY: p is a valid C string and how a valid open_how of its size.
    let r = unsafe { libc::syscall(libc::SYS_openat2, dirfd, p.as_ptr(), &how, std::mem::size_of::<OpenHow>()) };
    if r < 0 {
        return Err(errno());
    }
    // SAFETY: r is a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(r as RawFd) })
}

/// `read(fd, buf)` into `n` bytes: `None` on error.
pub fn read_up_to(fd: RawFd, n: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; n];
    match read(fd, &mut b) {
        Ok(k) => {
            b.truncate(k);
            Some(b)
        }
        Err(_) => None,
    }
}
