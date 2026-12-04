//! `lib/idmapping.c` and `lib/get_pid.c`'s `open_pidfd()`: what `newuidmap` and
//! `newgidmap` share.

use std::os::fd::{AsRawFd, OwnedFd};

use crate::libshadow::atoi::{get_pid, strtou_noneg};
use crate::libshadow::shadowlog::{fprintec, log, log_get_progname};
use crate::msg;
use crate::sys;

/// `<linux/capability.h>`.
const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;
const CAP_SETFCAP: u32 = 31;

/// `struct map_range`.
#[derive(Debug, Clone, Copy)]
pub struct MapRange {
    pub upper: u64,
    pub lower: u64,
    pub count: u64,
}

/// `open_pidfd()`: `/proc/<pid>/`, or `None` (with a message for a bad directory).
pub fn open_pidfd(pidstr: &[u8]) -> Option<OwnedFd> {
    let target = get_pid(pidstr).ok()?;
    let path = format!("/proc/{target}/");
    match sys::open(path.as_bytes(), libc::O_DIRECTORY, 0) {
        Ok(fd) => Some(fd),
        Err(e) => {
            fprintec(
                &msg!("Could not open proc directory for target ", target.to_string()),
                e.raw_os_error().unwrap_or(0),
            );
            None
        }
    }
}

/// `a2ul()` for the map arguments; an `ERANGE` says so.
fn arg(s: &[u8], min: u64, max: u64) -> Option<u64> {
    let (v, st) = strtou_noneg(s, 0, min, max);
    if st == 0 {
        return Some(v);
    }
    if st == libc::ERANGE {
        log(&msg!(log_get_progname(), ": subuid overflow detected.\n"));
    }
    None
}

/// `get_map_ranges()`.
pub fn get_map_ranges(ranges: i64, argc: i64, argv: &[Vec<u8>]) -> Option<Vec<MapRange>> {
    if ranges < 0 || argc < 0 {
        log(&msg!(log_get_progname(), ": error calculating number of arguments\n"));
        return None;
    }
    if ranges * 3 != argc {
        log(&msg!(
            log_get_progname(),
            ": ranges: ",
            ranges.to_string(),
            " is wrong for argc: ",
            argc.to_string(),
            "\n"
        ));
        return None;
    }
    let max = u64::from(u32::MAX - 1);
    let mut out = Vec::new();
    for i in 0..ranges as usize {
        let upper = arg(&argv[i * 3], 0, max)?;
        let lower = arg(&argv[i * 3 + 1], 0, max)?;
        let count = arg(&argv[i * 3 + 2], 1, u64::from(u32::MAX) - lower.max(upper))?;
        out.push(MapRange { upper, lower, count });
    }
    Some(out)
}

/// `write_mapping()`: give up everything but the one capability needed (and
/// `CAP_SETFCAP` for mapping uid 0), then write the map file.
pub fn write_mapping(proc_dir_fd: &OwnedFd, mappings: &[MapRange], map_file: &str, ruid: u32) {
    let progname = log_get_progname();
    let cap = match map_file {
        "uid_map" => CAP_SETUID,
        "gid_map" => CAP_SETGID,
        _ => {
            log(&msg!(progname, ": Invalid map file ", map_file, " specified\n"));
            sys::exit(1);
        }
    };
    if sys::geteuid() == 0 && sys::geteuid() != ruid {
        if !sys::prctl_keepcaps() {
            log(&msg!(progname, ": Could not prctl(PR_SET_KEEPCAPS)\n"));
            sys::exit(1);
        }
        if !sys::seteuid(ruid) {
            log(&msg!(progname, ": Could not seteuid to ", (ruid as i32).to_string(), "\n"));
            sys::exit(1);
        }
    }
    let mut effective: u32 = 1 << cap;
    // maps_lower_root()
    if cap == CAP_SETUID && mappings.iter().any(|m| m.lower == 0) {
        effective |= 1 << CAP_SETFCAP;
    }
    if !sys::capset_first(effective) {
        log(&msg!(progname, ": Could not set caps\n"));
        sys::exit(1);
    }
    // (ULONG_DIGITS + 1) * 3 * ranges + 1 bytes, ULONG_DIGITS being 21.
    let bufsize = (21 + 1) * 3 * mappings.len() + 1;
    let mut buf = Vec::new();
    for m in mappings {
        buf.extend_from_slice(format!("{} {} {}\n", m.upper, m.lower, m.count).as_bytes());
    }
    if buf.len() >= bufsize {
        log(&msg!(progname, ": seprintf failed!\n"));
        sys::exit(1);
    }
    let fd = match sys::samedev_openat(proc_dir_fd.as_raw_fd(), map_file, libc::O_WRONLY) {
        Ok(fd) => fd,
        Err(e) => {
            fprintec(&msg!(progname, ": open of ", map_file, " failed"), e);
            sys::exit(1);
        }
    };
    let mut rest: &[u8] = &buf;
    while !rest.is_empty() {
        match sys::write(fd.as_raw_fd(), rest) {
            Ok(0) => break,
            Ok(n) => rest = &rest[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                fprintec(&msg!(progname, ": write to ", map_file, " failed"), e.raw_os_error().unwrap_or(0));
                sys::exit(1);
            }
        }
    }
    if let Err(e) = sys::close(fd)
        && e.raw_os_error() != Some(libc::EINTR)
    {
        fprintec(&msg!(progname, ": closing ", map_file, " failed"), e.raw_os_error().unwrap_or(0));
        sys::exit(1);
    }
}
