//! `lib/fd.c`: `check_fds()`.

use crate::sys;

/// `check_fd()`: a closed standard descriptor is opened on `/dev/null`; if that
/// doesn't land on it, abort.
fn check_fd(fd: i32) {
    if sys::fd_is_open(fd) {
        return;
    }
    // The descriptor is kept open for the rest of the process, as in C.
    match sys::open_raw(b"/dev/null", libc::O_RDWR, 0) {
        Ok(d) if d == fd => {}
        _ => sys::abort(),
    }
}

/// `check_fds()`.
pub fn check_fds() {
    check_fd(0);
    check_fd(1);
    check_fd(2);
}
