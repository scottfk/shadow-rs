//! `lib/root_flag.c`: `--root`/`-R`, handled before the other options.

use crate::libshadow::defines::E_BAD_ARG;
use crate::libshadow::shadowlog::{fprinte, log, log_get_progname};
use crate::msg;
use crate::sys;

/// `process_root_flag()`.
pub fn process_root_flag(short_opt: &str, argv: &[Vec<u8>]) {
    let mut newroot: Option<Vec<u8>> = None;
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        let val = a.strip_prefix(b"--root=");
        if a == b"--root" || val.is_some() || a == short_opt.as_bytes() {
            if newroot.is_some() {
                log(&msg!(log_get_progname(), ": multiple --root options\n"));
                sys::exit(E_BAD_ARG);
            }
            if let Some(v) = val {
                newroot = Some(v.to_vec());
            } else if i + 1 == argv.len() {
                log(&msg!(log_get_progname(), ": option '", a, "' requires an argument\n"));
                sys::exit(E_BAD_ARG);
            } else {
                i += 1;
                newroot = Some(argv[i].clone());
            }
        }
        i += 1;
    }
    if let Some(r) = newroot {
        change_root(&r);
    }
}

/// `change_root()`.
fn change_root(newroot: &[u8]) {
    let p = log_get_progname();
    if sys::setregid(sys::getgid(), sys::getgid()).is_err() || sys::setreuid(sys::getuid(), sys::getuid()).is_err() {
        fprinte(&msg!(p, ": failed to drop privileges"));
        sys::exit(1);
    }
    if newroot.first() != Some(&b'/') {
        log(&msg!(p, ": invalid chroot path '", newroot, "', only absolute paths are supported.\n"));
        sys::exit(E_BAD_ARG);
    }
    if sys::exists(newroot).is_err() {
        fprinte(&msg!(p, ": cannot access chroot directory ", newroot));
        sys::exit(E_BAD_ARG);
    }
    if sys::chroot(newroot).is_err() {
        fprinte(&msg!(p, ": unable to chroot to directory ", newroot));
        sys::exit(E_BAD_ARG);
    }
    if sys::chdir(b"/").is_err() {
        fprinte(&msg!(p, ": cannot chdir in chroot directory ", newroot));
        sys::exit(E_BAD_ARG);
    }
}
