//! C's standard streams, used as the C programs use them: glibc's own `stdout`,
//! `stderr` and `stdin` `FILE`s, so the buffering is glibc's (and shared with what
//! libpam's `misc_conv()` writes).

use crate::sys::{self, Stream};

/// `fputs(s, stdout)`, `printf()` with the text already formatted.
pub fn out(s: &[u8]) {
    sys::fwrite(Stream::Out, s);
}

/// `puts(s)`.
pub fn puts(s: &[u8]) {
    let mut v = s.to_vec();
    v.push(b'\n');
    out(&v);
}

/// `fflush(stdout)`.
pub fn flush() {
    sys::fflush(Stream::Out);
}

/// What `exit()` flushes: glibc does it itself.
pub fn flush_all() {}

/// `fputs(s, stderr)`.
pub fn err(s: &[u8]) {
    sys::fwrite(Stream::Err, s);
}

/// `fgets(buf, size, stdin)`.
pub fn fgets(size: usize) -> Option<Vec<u8>> {
    sys::fgets_stdin(size)
}
