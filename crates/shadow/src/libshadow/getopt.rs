//! `lib/getopt/getopt.h` (new in 4.20.5): `shortopt()`.

use crate::sys::{self, LongOpt};

/// `shortopt()`: the short option the long option `lopt` stands for, or -1 (with errno
/// `ENOENT`) when there's no such long option.
pub fn shortopt(lopts: &[LongOpt], lopt: &str) -> i32 {
    match lopts.iter().find(|l| l.name == lopt) {
        Some(l) => i32::from(l.val),
        None => {
            sys::set_errno(libc::ENOENT);
            -1
        }
    }
}
