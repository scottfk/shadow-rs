//! Constants from `lib/defines.h`, `lib/exitcodes.h` and `config.h`.

pub const E_SUCCESS: i32 = 0;
pub const E_NOPERM: i32 = 1;
pub const E_USAGE: i32 = 2;
pub const E_BAD_ARG: i32 = 3;
pub const E_SHADOW_NOTFOUND: i32 = 15;
pub const E_CMD_NOEXEC: i32 = 126;
pub const E_CMD_NOTFOUND: i32 = 127;

/// `DAY`: seconds per day.
pub const DAY: i64 = 24 * 3600;

pub const PASSWD_FILE: &[u8] = b"/etc/passwd";
pub const GROUP_FILE: &[u8] = b"/etc/group";
pub const SHADOW_FILE: &[u8] = b"/etc/shadow";
pub const SGROUP_FILE: &[u8] = b"/etc/gshadow";
pub const SUBUID_FILE: &[u8] = b"/etc/subuid";
pub const SUBGID_FILE: &[u8] = b"/etc/subgid";

/// `SHADOW_PASSWD_STRING`.
pub const SHADOW_PASSWD_STRING: &[u8] = b"x";

/// `SHADOW_SP_FLAG_UNSET`: `(unsigned long) -1`.
pub const SHADOW_SP_FLAG_UNSET: u64 = u64::MAX;

/// `PASSWD_ENTRY_MAX_LENGTH`.
pub const PASSWD_ENTRY_MAX_LENGTH: usize = 32768;

/// `LOGIN_NAME_MAX` (glibc's `<bits/local_lim.h>`).
pub const LOGIN_NAME_MAX: usize = 256;

/// `PATH_MAX`.
pub const PATH_MAX: usize = 4096;

/// `BUFSIZ`.
pub const BUFSIZ: usize = 8192;

pub use libc::{LOG_ALERT, LOG_CRIT, LOG_ERR, LOG_INFO, LOG_WARNING as LOG_WARN};
