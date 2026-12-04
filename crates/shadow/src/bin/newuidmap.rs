//! `src/newuidmap.c`: set the uid map of a process in a new user namespace.
//!
//! Installed setuid root. A user may map their own uid, and the subordinate uids
//! `/etc/subuid` gives them, into the user namespace of a process they own.
//!
//! Unlike the other programs, it neither cleans the environment nor checks the
//! standard descriptors, as in C.

#![cfg_attr(not(test), no_main)]

use std::os::fd::AsRawFd;

use shadow::glibc::Passwd;
use shadow::libshadow::defines::LOG_WARN;
use shadow::libshadow::getdef::getdef_bool;
use shadow::libshadow::idmapping::{MapRange, get_map_ranges, open_pidfd, write_mapping};
use shadow::libshadow::myname::get_my_pwent;
use shadow::libshadow::shadowlog::{fprinte, log_set_progname, syslog};
use shadow::libshadow::stdio::err;
use shadow::libshadow::subordinateio::{self, Which};
use shadow::msg;
use shadow::sys;

const PROG: &str = "newuidmap";

/// `verify_range()`.
fn verify_range(pw: &Passwd, r: &MapRange) -> bool {
    if r.count == 0 {
        return false;
    }
    if subordinateio::have_sub_ids(Which::Uid, &pw.name, r.lower, r.count) {
        return true;
    }
    r.count == 1 && u64::from(pw.uid) == r.lower
}

/// `usage()`.
fn usage() -> ! {
    err(&msg!("usage: ", PROG, " <pid> <uid> <loweruid> <count> [ <uid> <loweruid> <count> ] ... \n"));
    sys::exit(1);
}

shadow::c_main!(main);

fn main() {
    log_set_progname(PROG);
    let argv: Vec<Vec<u8>> = {
        use std::os::unix::ffi::OsStringExt;
        std::env::args_os().map(|a| a.into_vec()).collect()
    };
    if argv.len() < 2 {
        usage();
    }
    let Some(proc_dir_fd) = open_pidfd(&argv[1]) else { usage() };
    let Some(pw) = get_my_pwent() else {
        err(&msg!(PROG, ": Cannot determine your user name.\n"));
        syslog(LOG_WARN, &msg!("Cannot determine the user name of the caller (UID ", sys::getuid().to_string(), ")"));
        sys::exit(1);
    };
    let st = match sys::fstat(proc_dir_fd.as_raw_fd()) {
        Ok(st) => st,
        Err(e) => {
            sys::set_errno(e.raw_os_error().unwrap_or(0));
            fprinte(&msg!(PROG, ": Could not stat directory for target process"));
            sys::exit(1);
        }
    };
    if sys::getuid() != pw.uid
        || (!getdef_bool("GRANT_AUX_GROUP_SUBIDS") && sys::getgid() != pw.gid)
        || pw.uid != st.uid
        || sys::getgid() != st.gid
    {
        err(&msg!(
            PROG,
            ": Target process is owned by a different user: uid:",
            sys::getuid().to_string(),
            " pw_uid:",
            pw.uid.to_string(),
            " st_uid:",
            st.uid.to_string(),
            ", gid:",
            sys::getgid().to_string(),
            " pw_gid:",
            pw.gid.to_string(),
            " st_gid:",
            st.gid.to_string(),
            "\n"
        ));
        sys::exit(1);
    }
    if subordinateio::want_file(Which::Uid) && subordinateio::open(Which::Uid, libc::O_RDONLY) == 0 {
        fprinte(&msg!(PROG, ": cannot open ", subordinateio::dbname(Which::Uid)));
        sys::exit(1);
    }
    let argc = argv.len() as i64;
    let ranges = ((argc - 2) + 2) / 3;
    let Some(mappings) = get_map_ranges(ranges, argc - 2, &argv[2..]) else { usage() };
    for m in &mappings {
        if !verify_range(&pw, m) {
            err(&msg!(
                PROG,
                ": uid range [",
                m.upper.to_string(),
                "-",
                (m.upper + m.count).to_string(),
                ") -> [",
                m.lower.to_string(),
                "-",
                (m.lower + m.count).to_string(),
                ") not allowed\n"
            ));
            sys::exit(1);
        }
    }
    write_mapping(&proc_dir_fd, &mappings, "uid_map", pw.uid);
    if subordinateio::want_file(Which::Uid) {
        subordinateio::close(Which::Uid);
    }
    sys::exit(0);
}
