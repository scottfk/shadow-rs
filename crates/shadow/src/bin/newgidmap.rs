//! `src/newgidmap.c`: set the gid map of a process in a new user namespace.
//!
//! Installed setuid root. A user may map their own gid, and the subordinate gids
//! `/etc/subgid` gives them, into the user namespace of a process they own. Unless
//! a subordinate range was mapped, the process's `setgroups` is set to "deny".
//!
//! Like newuidmap, and unlike the other programs, it neither cleans the environment nor checks the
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

const PROG: &str = "newgidmap";

/// `verify_range()`: a subordinate range allows `setgroups`.
fn verify_range(pw: &Passwd, r: &MapRange, allow_setgroups: &mut bool) -> bool {
    if r.count == 0 {
        return false;
    }
    if subordinateio::have_sub_ids(Which::Gid, &pw.name, r.lower, r.count) {
        *allow_setgroups = true;
        return true;
    }
    r.count == 1 && u64::from(sys::getgid()) == r.lower
}

/// `write_setgroups()`: "deny" unless allowed (and unless it's "deny" already).
fn write_setgroups(proc_dir_fd: &std::os::fd::OwnedFd, allow_setgroups: bool) {
    let policy: &[u8] = b"deny\n";
    if allow_setgroups {
        return;
    }
    let fd = match sys::samedev_openat(proc_dir_fd.as_raw_fd(), "setgroups", libc::O_RDWR | libc::O_CLOEXEC) {
        Ok(fd) => fd,
        Err(e) if e == libc::ENOENT => {
            err(&msg!(PROG, ": kernel doesn't support setgroups restrictions\n"));
            return;
        }
        Err(e) => {
            sys::set_errno(e);
            fprinte(&msg!(PROG, ": couldn't open process setgroups"));
            sys::exit(1);
        }
    };
    let Some(cur) = sys::read_up_to(fd.as_raw_fd(), 4096) else {
        fprinte(&msg!(PROG, ": failed to read setgroups"));
        sys::exit(1);
    };
    if cur.starts_with(policy) {
        return;
    }
    if sys::lseek_start(fd.as_raw_fd()).is_err() {
        fprinte(&msg!(PROG, ": failed to seek setgroups"));
        sys::exit(1);
    }
    if sys::write(fd.as_raw_fd(), policy).is_err() {
        fprinte(&msg!(PROG, ": failed to setgroups ", policy, " policy"));
        sys::exit(1);
    }
}

/// `usage()`.
fn usage() -> ! {
    err(&msg!("usage: ", PROG, " <pid> <gid> <lowergid> <count> [ <gid> <lowergid> <count> ] ... \n"));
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
    if subordinateio::want_file(Which::Gid) && subordinateio::open(Which::Gid, libc::O_RDONLY) == 0 {
        fprinte(&msg!(PROG, ": cannot open ", subordinateio::dbname(Which::Gid)));
        sys::exit(1);
    }
    let argc = argv.len() as i64;
    let ranges = ((argc - 2) + 2) / 3;
    let Some(mappings) = get_map_ranges(ranges, argc - 2, &argv[2..]) else { usage() };
    let mut allow_setgroups = false;
    for m in &mappings {
        if !verify_range(&pw, m, &mut allow_setgroups) {
            err(&msg!(
                PROG,
                ": gid range [",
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
    write_setgroups(&proc_dir_fd, allow_setgroups);
    write_mapping(&proc_dir_fd, &mappings, "gid_map", pw.uid);
    if subordinateio::want_file(Which::Gid) {
        subordinateio::close(Which::Gid);
    }
    sys::exit(0);
}
