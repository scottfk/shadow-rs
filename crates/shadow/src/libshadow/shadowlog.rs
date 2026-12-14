//! `lib/shadowlog.c`, and the `eprintf()`/`fprinte()`/`SYSLOG()` macros.

use std::cell::RefCell;
use std::mem::ManuallyDrop;

use crate::libshadow::stdio;
use crate::sys;

thread_local! {
    // ManuallyDrop: no destructor for exit() to run, as for C's globals (see sys::exit).
    static PROGNAME: ManuallyDrop<RefCell<String>> = ManuallyDrop::new(RefCell::new("libshadow".to_string()));
}

/// `log_set_progname()`.
pub fn log_set_progname(p: &str) {
    PROGNAME.with(|n| *n.borrow_mut() = p.to_string());
}

/// `log_get_progname()`.
pub fn log_get_progname() -> String {
    PROGNAME.with(|n| n.borrow().clone())
}

/// `fprintf(log_get_logfd(), ...)`: every program here sets the log stream to stderr.
pub fn log(s: &[u8]) {
    stdio::err(s);
}

/// `fprinte(stream, fmt, ...)` with errno `e`: the message, `": "` unless it's empty,
/// `strerror(e)` and a newline.
pub fn fprintec(msg: &[u8], e: i32) {
    let mut v = msg.to_vec();
    if !msg.is_empty() {
        v.extend_from_slice(b": ");
    }
    v.extend_from_slice(&sys::strerror(e));
    v.push(b'\n');
    stdio::err(&v);
}

/// `fprinte()` with the current errno.
pub fn fprinte(msg: &[u8]) {
    fprintec(msg, sys::errno());
}

/// `SYSLOG(prio, ...)`.
pub fn syslog(prio: i32, msg: &[u8]) {
    sys::syslog(prio, msg);
}

/// `SYSLOGE(prio, ...)`: the message, `": "` and `strerror(errno)`.
pub fn sysloge(prio: i32, msg: &[u8]) {
    let mut v = msg.to_vec();
    v.extend_from_slice(b": ");
    v.extend_from_slice(&sys::strerror(sys::errno()));
    sys::syslog(prio, &v);
}

/// Build a message from parts, some of them bytes from files or the command line.
#[macro_export]
macro_rules! msg {
    ($($part:expr),* $(,)?) => {{
        let mut v: Vec<u8> = Vec::new();
        $( $crate::libshadow::shadowlog::Part::put_into(&$part, &mut v); )*
        v
    }};
}

/// Something that goes into a [`msg!`].
pub trait Part {
    fn put_into(&self, v: &mut Vec<u8>);
}

impl Part for &str {
    fn put_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(self.as_bytes());
    }
}

impl Part for String {
    fn put_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(self.as_bytes());
    }
}

impl Part for &[u8] {
    fn put_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(self);
    }
}

impl Part for Vec<u8> {
    fn put_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(self);
    }
}

impl Part for &Vec<u8> {
    fn put_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(self);
    }
}

impl<const N: usize> Part for &[u8; N] {
    fn put_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(&self[..]);
    }
}
