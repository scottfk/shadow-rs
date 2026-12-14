//! `lib/pam_pass.c` and `lib/pam_pass_non_interactive.c`: changing a password
//! through PAM.

use crate::libshadow::shadowlog::{log, log_get_progname};
use crate::libshadow::stdio::out;
use crate::msg;
use crate::sys::{self, PamHandle};

const E_PAM_ERR: i32 = 10;

/// `do_pam_passwd()`: `pam_chauthtok()` with libpam_misc's terminal conversation;
/// exits 10 on failure.
pub fn do_pam_passwd(user: &[u8], silent: bool, change_expired: bool) {
    let mut flags = 0;
    if silent {
        flags |= sys::PAM_SILENT;
    }
    if change_expired {
        flags |= sys::PAM_CHANGE_EXPIRED_AUTHTOK;
    }
    let mut h = match PamHandle::start("passwd", user, None) {
        Ok(h) => h,
        Err(r) => {
            log(&msg!("passwd: pam_start() failed, error ", r.to_string(), "\n"));
            sys::exit(E_PAM_ERR);
        }
    };
    let ret = h.chauthtok(flags);
    if ret != sys::PAM_SUCCESS {
        log(&msg!("passwd: ", h.strerror(ret), "\n"));
        log(b"passwd: password unchanged\n");
        h.end(ret);
        sys::exit(E_PAM_ERR);
    }
    log(b"passwd: password updated successfully\n");
    h.end(sys::PAM_SUCCESS);
}

/// `ni_conv()`: every echo-off prompt gets the password; messages are printed.
fn ni_conv(password: Vec<u8>) -> Box<sys::Converse> {
    let password = crate::libshadow::agetpass::Pass(password);
    Box::new(move |msgs: &[sys::PamMsg]| {
        let mut answers = Vec::with_capacity(msgs.len());
        for m in msgs {
            match m.style {
                sys::PAM_PROMPT_ECHO_ON => {
                    log(&msg!(log_get_progname(), ": PAM modules requesting echoing are not supported.\n"));
                    return Err(());
                }
                sys::PAM_PROMPT_ECHO_OFF => answers.push(Some(crate::libshadow::agetpass::Pass(password.0.clone()))),
                sys::PAM_ERROR_MSG => {
                    let Some(t) = &m.msg else { return Err(()) };
                    log(&msg!(t, "\n"));
                    answers.push(None);
                }
                sys::PAM_TEXT_INFO => {
                    let Some(t) = &m.msg else { return Err(()) };
                    out(&msg!(t, "\n"));
                    answers.push(None);
                }
                s => {
                    log(&msg!(log_get_progname(), ": conversation type ", s.to_string(), " not supported.\n"));
                    return Err(());
                }
            }
        }
        Ok(answers)
    })
}

/// `do_pam_passwd_non_interactive()`: 0 on success, 1 on failure.
pub fn do_pam_passwd_non_interactive(pam_service: &str, username: &[u8], password: &[u8]) -> i32 {
    let mut h = match PamHandle::start(pam_service, username, Some(ni_conv(password.to_vec()))) {
        Ok(h) => h,
        Err(r) => {
            log(&msg!(log_get_progname(), ": (user ", username, ") pam_start failure ", r.to_string(), "\n"));
            return 1;
        }
    };
    let ret = h.chauthtok(0);
    if ret != sys::PAM_SUCCESS {
        log(&msg!(
            log_get_progname(),
            ": (user ",
            username,
            ") pam_chauthtok() failed, error:\n",
            h.strerror(ret),
            "\n"
        ));
    }
    h.end(sys::PAM_SUCCESS);
    i32::from(ret != sys::PAM_SUCCESS)
}

/// The PAM check `chsh` and `chfn` make in `check_perms()`: `pam_authenticate()`
/// and `pam_acct_mgmt()` for the caller (from `getpwuid(getuid())`), with
/// libpam_misc's conversation; exits 1 when either fails.
pub fn check_perms_pam(prog: &str) {
    const E_NOPERM: i32 = 1;
    let pampw = sys::getpwuid_s(sys::getuid());
    let Some(pampw) = pampw else {
        crate::libshadow::stdio::err(&msg!(prog, ": Cannot determine your user name.\n"));
        sys::exit(E_NOPERM);
    };
    let (h, mut retval) = match PamHandle::start(prog, &pampw.name, None) {
        Ok(h) => (Some(h), sys::PAM_SUCCESS),
        Err(r) => (None, r),
    };
    let mut h = h;
    if retval == sys::PAM_SUCCESS
        && let Some(h) = h.as_mut()
    {
        retval = h.authenticate(0);
    }
    if retval == sys::PAM_SUCCESS
        && let Some(h) = h.as_mut()
    {
        retval = h.acct_mgmt(0);
    }
    if retval != sys::PAM_SUCCESS {
        let e = match &h {
            Some(h) => h.strerror(retval),
            None => sys::pam_strerror_nohandle(retval),
        };
        crate::libshadow::stdio::err(&msg!(prog, ": PAM: ", &e, "\n"));
        crate::libshadow::shadowlog::syslog(crate::libshadow::defines::LOG_ERR, &e);
        if let Some(h) = h {
            h.end(retval);
        }
        sys::exit(E_NOPERM);
    }
    if let Some(h) = h {
        h.end(retval);
    }
}
