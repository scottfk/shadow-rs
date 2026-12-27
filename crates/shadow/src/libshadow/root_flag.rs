//! `lib/root_flag.c`: `--root`/`-R`, handled before the other options.

use crate::libshadow::defines::E_BAD_ARG;
use crate::libshadow::getopt::shortopt;
use crate::libshadow::shadowlog::{fprinte, log, log_get_progname};
use crate::msg;
use crate::sys;

/// `process_root_flag()`: a pass of glibc's `getopt_long()` over the program's own
/// options, before they're parsed for real, looking for the one `--root` stands for.
/// Other options are left to the real pass. QUIRK: getopt's complaints about them (an
/// unknown option, a missing argument) are printed by this pass too, and again by
/// `process_prefix_flag()`'s. `g` is the program's own array, which this pass permutes
/// as in C.
pub fn process_root_flag(g: &mut sys::Getopt, lopts: &[sys::LongOpt]) {
    let sopt = shortopt(lopts, "root");
    if sopt == -1 {
        fprinte(&msg!(log_get_progname(), ": shortopt"));
        sys::exit(libc::EXIT_FAILURE);
    }
    let mut newroot: Option<Vec<u8>> = None;
    g.reset();
    while let Some((c, optarg)) = g.next() {
        if c == sopt {
            if newroot.is_some() {
                log(&msg!(log_get_progname(), ": multiple --root options\n"));
                sys::exit(E_BAD_ARG);
            }
            newroot = Some(optarg.unwrap_or_default());
        }
    }
    g.reset();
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
