//! `lib/sssd.c`: `sss_cache -U`/`-G` after the files change, when sssd is installed.

use crate::libshadow::defines::{E_CMD_NOTFOUND, LOG_WARN};
use crate::libshadow::shadowlog::{log_get_progname, syslog};
use crate::libshadow::spawn::run_command;
use crate::msg;
use crate::sys;

pub const SSSD_DB_PASSWD: i32 = 0x001;
pub const SSSD_DB_GROUP: i32 = 0x002;

/// `sssd_flush_cache()`.
pub fn sssd_flush_cache(dbflags: i32) -> i32 {
    let cmd: &[u8] = b"/usr/sbin/sss_cache";
    if dbflags & (SSSD_DB_PASSWD | SSSD_DB_GROUP) == 0 {
        return 0;
    }
    if let Err(e) = sys::stat(cmd)
        && e.raw_os_error() == Some(libc::ENOENT)
    {
        return 0;
    }
    let mut arg = b"-".to_vec();
    if dbflags & SSSD_DB_PASSWD != 0 {
        arg.push(b'U');
    }
    if dbflags & SSSD_DB_GROUP != 0 {
        arg.push(b'G');
    }
    let failed = msg!(log_get_progname(), ": Failed to flush the sssd cache.");
    let Ok(status) = run_command(cmd, &[b"sss_cache", &arg], Some(&[])) else {
        syslog(LOG_WARN, &failed);
        return -1;
    };
    let code = libc::WEXITSTATUS(status);
    if !libc::WIFEXITED(status) {
        syslog(
            LOG_WARN,
            &msg!(
                log_get_progname(),
                ": sss_cache did not terminate normally (signal ",
                libc::WTERMSIG(status).to_string(),
                ")"
            ),
        );
        return -1;
    } else if code == E_CMD_NOTFOUND {
        return 0;
    } else if code != 0 {
        syslog(LOG_WARN, &msg!(log_get_progname(), ": sss_cache exited with status ", code.to_string()));
        syslog(LOG_WARN, &failed);
        return -1;
    }
    0
}
