//! `lib/pwd_init.c` and `lib/pwd2spwd.c`.

use crate::glibc::{Passwd, Spwd};
use crate::libshadow::defines::SHADOW_SP_FLAG_UNSET;

/// `pwd_init()`: no core dumps, no other limits, keyboard and hangup signals
/// ignored, umask 077.
pub fn pwd_init() {
    // SAFETY: setrlimit, signal and umask take plain values and a valid rlimit.
    unsafe {
        let mut rlim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &rlim);
        rlim.rlim_cur = libc::RLIM_INFINITY;
        rlim.rlim_max = libc::RLIM_INFINITY;
        for r in [
            libc::RLIMIT_AS,
            libc::RLIMIT_CPU,
            libc::RLIMIT_DATA,
            libc::RLIMIT_FSIZE,
            libc::RLIMIT_NOFILE,
            libc::RLIMIT_RSS,
            libc::RLIMIT_STACK,
        ] {
            libc::setrlimit(r, &rlim);
        }
        for s in [
            libc::SIGALRM,
            libc::SIGHUP,
            libc::SIGINT,
            libc::SIGPIPE,
            libc::SIGQUIT,
            libc::SIGTERM,
            libc::SIGTSTP,
            libc::SIGTTOU,
        ] {
            libc::signal(s, libc::SIG_IGN);
        }
        libc::umask(0o077);
    }
}

/// `pwd_to_spwd()`: a shadow entry for a passwd entry, with no aging.
pub fn pwd_to_spwd(pw: &Passwd) -> Spwd {
    Spwd {
        namp: pw.name.clone(),
        pwdp: pw.passwd.clone(),
        lstchg: -1,
        min: -1,
        max: -1,
        warn: -1,
        inact: -1,
        expire: -1,
        flag: SHADOW_SP_FLAG_UNSET,
    }
}
