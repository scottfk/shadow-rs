//! `lib/spawn.c`: `run_command()`.

use crate::libshadow::shadowlog::{fprintec, log_get_progname};
use crate::libshadow::stdio;
use crate::msg;
use crate::sys;

/// `run_command(cmd, argv, envp, &status)`: `Ok(status)` once the child is gone, or
/// `Err(())` when it couldn't be started or waited for (the message is out already).
/// `envp` of `None` is the current environment.
#[allow(clippy::result_unit_err)]
pub fn run_command(cmd: &[u8], argv: &[&[u8]], envp: Option<&[&[u8]]>) -> Result<i32, ()> {
    let env_owned;
    let envp: &[&[u8]] = match envp {
        Some(e) => e,
        None => {
            env_owned = sys::environment();
            &env_owned.iter().map(|v| v.as_slice()).collect::<Vec<_>>()
        }
    };
    stdio::flush();
    let prefix = msg!(log_get_progname(), ": cannot execute ", cmd);
    let pid = match sys::spawn(cmd, argv, envp, &prefix) {
        Ok(p) => p,
        Err(e) => {
            fprintec(&prefix, e.raw_os_error().unwrap_or(0));
            return Err(());
        }
    };
    let mut status = 0;
    loop {
        match sys::waitpid(pid) {
            Err(e) if e == libc::ECHILD => {
                // C breaks out with wpid == -1 and reports it below.
                fprintec(&msg!(log_get_progname(), ": waitpid (status: ", status.to_string(), ")"), e);
                return Err(());
            }
            Err(e) if e == libc::EINTR => {}
            Err(e) => {
                fprintec(&msg!(log_get_progname(), ": waitpid (status: ", status.to_string(), ")"), e);
                return Err(());
            }
            Ok((w, st)) => {
                status = st;
                if w == pid {
                    return Ok(status);
                }
            }
        }
    }
}
