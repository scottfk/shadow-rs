//! `lib/nss.c`: the subid NSS module named by a `subid:` line in
//! `/etc/nsswitch.conf` (`libsubid_<name>.so`), if any.

use std::sync::OnceLock;

use crate::libshadow::shadowlog::{fprinte, log};
use crate::libshadow::strtok::c_str;
use crate::msg;
use crate::sys;

const NSSWITCH: &[u8] = b"/etc/nsswitch.conf";

/// `enum subid_type`.
#[derive(Debug, Clone, Copy)]
pub enum IdType {
    Uid = 1,
    Gid = 2,
}

/// A loaded module.
#[derive(Debug)]
pub struct SubidNss {
    lib: sys::Dl,
}

impl SubidNss {
    /// `has_range(owner, start, count, idtype, &found)`: `Some(found)` on success.
    pub fn has_range(&self, owner: &[u8], start: u64, count: u64, t: IdType) -> Option<bool> {
        self.lib.subid_has_range(owner, start, count, t as i32)
    }
}

static HANDLE: OnceLock<Option<SubidNss>> = OnceLock::new();

/// `get_subid_nss_handle()`: `nss_init()` once.
pub fn get_subid_nss_handle() -> Option<&'static SubidNss> {
    HANDLE.get_or_init(nss_init).as_ref()
}

/// `nss_init()`.
fn nss_init() -> Option<SubidNss> {
    let content = match std::fs::read("/etc/nsswitch.conf") {
        Ok(c) => c,
        Err(e) => {
            if e.raw_os_error() != Some(libc::ENOENT) {
                sys::set_errno(e.raw_os_error().unwrap_or(0));
                fprinte(&msg!("Failed opening ", NSSWITCH));
            }
            return None;
        }
    };
    let mut p: Option<Vec<u8>> = None;
    for raw in content.split_inclusive(|&c| c == b'\n') {
        // stpsep(line, "\n"): a line without one (or with a NUL first) is non-text.
        let Some(nl) = raw.iter().position(|&c| c == b'\n' || c == 0).filter(|&i| raw[i] == b'\n') else {
            log(&msg!(NSSWITCH, ": Non-text file.\n"));
            return None;
        };
        let line = &raw[..nl];
        if line.starts_with(b"#") || line.len() < 7 || !line[..6].eq_ignore_ascii_case(b"subid:") {
            continue;
        }
        let rest = &line[6..];
        let s = rest.iter().position(|&c| c != b' ' && c != b'\t').unwrap_or(rest.len());
        if s < rest.len() {
            p = Some(rest[s..].to_vec());
            break;
        }
    }
    let mut p = p?;
    if let Some(i) = p.iter().position(|&c| c == b' ' || c == b'\t') {
        p.truncate(i);
    }
    if p.is_empty() {
        log(b"No usable subid NSS module found, using files\n");
        return None;
    }
    if p == b"files" {
        return None;
    }
    if p.len() > 50 {
        log(&msg!("Subid NSS module name too long (longer than 50 characters): ", &p, "\n"));
        log(b"Using files\n");
        return None;
    }
    let libname = msg!("libsubid_", c_str(&p), ".so");
    let lib = match sys::Dl::open(&libname) {
        Ok(l) => l,
        Err(e) => {
            log(&msg!("Error opening ", &libname, ": ", e, "\n"));
            log(b"Using files\n");
            return None;
        }
    };
    for (sym, what) in [
        ("shadow_subid_has_range", "has_range"),
        ("shadow_subid_list_owner_ranges", "list_owner_ranges"),
        ("shadow_subid_find_subid_owners", "find_subid_owners"),
        ("shadow_subid_free", "subid_free"),
    ] {
        if !lib.has(sym) {
            log(&msg!(&libname, " did not provide @", what, "@\n"));
            return None;
        }
    }
    Some(SubidNss { lib })
}
