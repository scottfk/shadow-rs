//! `lib/nscd.c`: `nscd -i <service>` after the files change.

use crate::libshadow::defines::E_CMD_NOTFOUND;
use crate::libshadow::shadowlog::{log, log_get_progname};
use crate::libshadow::spawn::run_command;
use crate::msg;

const MSG_NSCD_FLUSH_CACHE_FAILED: &str = ": Failed to flush the nscd cache.\n";

/// `nscd_flush_cache()`.
pub fn nscd_flush_cache(service: &[u8]) -> i32 {
    let Ok(status) = run_command(b"/usr/sbin/nscd", &[b"nscd", b"-i", service], Some(&[])) else {
        log(&msg!(log_get_progname(), MSG_NSCD_FLUSH_CACHE_FAILED));
        return -1;
    };
    let code = libc::WEXITSTATUS(status);
    if !libc::WIFEXITED(status) {
        log(&msg!(
            log_get_progname(),
            ": nscd did not terminate normally (signal ",
            libc::WTERMSIG(status).to_string(),
            ")\n"
        ));
        return -1;
    } else if code == E_CMD_NOTFOUND || code == 1 {
        return 0;
    } else if code != 0 {
        log(&msg!(log_get_progname(), ": nscd exited with status ", code.to_string(), "\n"));
        log(&msg!(log_get_progname(), MSG_NSCD_FLUSH_CACHE_FAILED));
        return -1;
    }
    0
}
